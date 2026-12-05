package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/prog"
)

type Runner struct {
	BaseCtx  context.Context
	Cfg0     string
	Cfg1     string
	Snapshot bool
	VMCount  int
	Verbose  bool
	LogFile  *os.File
	// Status, if set, receives short progress messages (VM boot, snapshot setup) for the UI.
	Status func(string)

	mu    sync.Mutex
	vm0   *vmSession
	vm1   *vmSession
	logMu sync.Mutex
}

type RerunResult struct {
	Res0 *queue.Result
	Res1 *queue.Result
	Err0 error
	Err1 error
}

// vmSession keeps an aflow.RunnerManager (and its QEMU VM pool) alive across reruns.
type vmSession struct {
	rm     *aflow.RunnerManager
	target *prog.Target
	cancel context.CancelFunc
	doneCh chan struct{}
	err    error
	tmpDir string
	vms    int // number of VMs in the pool
	slots  int // programs the pool can run at once (VMs x executor procs)
}

func (r *Runner) logLine(msg string) {
	if r.LogFile == nil {
		return
	}
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	r.logMu.Lock()
	fmt.Fprintf(r.LogFile, "%s %s\n", time.Now().Format("15:04:05.000"), msg)
	r.logMu.Unlock()
}

// Write implements io.Writer so stdlib/syzkaller pkg/log output goes to LogFile when --verbose is set.
func (r *Runner) Write(p []byte) (int, error) {
	if r.LogFile != nil {
		for _, line := range strings.Split(string(p), "\n") {
			r.logLine(line)
		}
	}
	return len(p), nil
}

func (r *Runner) status(msg string) {
	r.logLine("[runner] " + msg)
	if r.Status != nil {
		r.Status(msg)
	}
}

// snapshotWarmupTimeout bounds the one-time snapshot setup per VM: executor handshake,
// feature setup and QEMU savevm of the whole guest memory (can take minutes).
const snapshotWarmupTimeout = 15 * time.Minute

// warmupSnapshot forces every VM in the pool to take its snapshot before the session is
// declared ready. execbackend's snapshot server is lazy: it boots each VM a second time after
// the machine check and only takes the snapshot when that VM receives its first request.
// Without this, the first real rerun silently waits for all of that.
func warmupSnapshot(ctx context.Context, rm *aflow.RunnerManager, target *prog.Target, vms int, logf aflow.LogFunc) error {
	p, err := target.Deserialize([]byte("getpid()\n"), prog.NonStrict)
	if err != nil {
		return fmt.Errorf("snapshot warm-up: deserialize: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, snapshotWarmupTimeout)
	defer cancel()
	// One program per VM. Requests go to whichever VM asks first, but a VM that is busy taking
	// its snapshot does not poll, so idle VMs pick up the remaining warm-up programs.
	progs := make([]*prog.Prog, max(vms, 1))
	for i := range progs {
		progs[i] = p.Clone()
	}
	start := time.Now()
	res, err := rm.SubmitBatch(ctx, progs)
	if err != nil {
		return fmt.Errorf("snapshot warm-up: %w", err)
	}
	for _, r := range res {
		if r == nil || r.Status != queue.Success {
			return fmt.Errorf("snapshot warm-up failed: %+v", r)
		}
	}
	logf(0, "snapshot ready after %v", time.Since(start).Round(time.Second))
	return nil
}

func vmCountOf(raw json.RawMessage) int {
	var m struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(raw, &m); err != nil || m.Count < 1 {
		return 1
	}
	return m.Count
}

func startSession(appCtx, waitCtx context.Context, cfgPath string, snapshot bool, vmCount int,
	logf aflow.LogFunc, status func(string)) (*vmSession, error) {
	logf(0, "loading config %s", cfgPath)
	cfg, err := mgrconfig.LoadPartialFile(cfgPath)
	if err != nil {
		logf(0, "load config failed: %v", err)
		return nil, err
	}
	tmpDir, err := os.MkdirTemp("", "syz-triage-*")
	if err != nil {
		return nil, err
	}

	cfg.Workdir = tmpDir
	cfg.HTTP = ""
	cfg.RPC = ":0"
	cfg.Snapshot = snapshot
	if snapshot {
		cfg.Procs = 1
	}
	if vmCount > 0 {
		if patched, err := setVMCount(cfg.VM, vmCount); err == nil {
			cfg.VM = patched
		}
	}
	if err := mgrconfig.Complete(cfg); err != nil {
		os.RemoveAll(tmpDir)
		logf(0, "complete config failed: %v", err)
		return nil, err
	}

	logf(0, "launching %s (type=%s snapshot=%v procs=%d workdir=%s vm=%s)",
		cfg.Name, cfg.Type, cfg.Snapshot, cfg.Procs, cfg.Workdir, string(cfg.VM))

	if appCtx == nil {
		appCtx = context.Background()
	}
	sessCtx, cancel := context.WithCancel(appCtx)
	readyCh := make(chan *aflow.RunnerManager, 1)
	doneCh := make(chan struct{})
	s := &vmSession{
		target: cfg.Target,
		cancel: cancel,
		doneCh: doneCh,
		tmpDir: tmpDir,
		vms:    vmCountOf(cfg.VM),
		slots:  vmCountOf(cfg.VM) * max(cfg.Procs, 1),
	}

	go func() {
		defer close(doneCh)
		// Keep debug=false because vm/qemu tees console output directly to os.Stdout when debug=true.
		s.err = aflow.RunIsolatedManager(sessCtx, cfg, false, logf, func(ctx context.Context, rm *aflow.RunnerManager) error {
			logf(0, "VM ready (%s)", cfg.Name)
			readyCh <- rm
			<-ctx.Done()
			logf(0, "VM stopping (%s)", cfg.Name)
			return nil
		})
		if s.err != nil {
			logf(0, "manager exited (%s): %v", cfg.Name, s.err)
		}
	}()

	select {
	case rm := <-readyCh:
		s.rm = rm
		if !snapshot {
			return s, nil
		}
		status(fmt.Sprintf("%s: machine check done, taking VM snapshot (one-time, can take minutes)...", cfg.Name))
		warmCtx, warmCancel := context.WithCancel(waitCtx)
		go func() {
			// Abort the warm-up if the session dies underneath it.
			select {
			case <-doneCh:
				warmCancel()
			case <-warmCtx.Done():
			}
		}()
		err := warmupSnapshot(warmCtx, rm, cfg.Target, s.vms, logf)
		warmCancel()
		if err != nil {
			logf(0, "%v", err)
			s.close()
			return nil, err
		}
		status(fmt.Sprintf("%s: snapshot ready", cfg.Name))
		return s, nil
	case <-doneCh:
		cancel()
		os.RemoveAll(tmpDir)
		if s.err != nil {
			return nil, s.err
		}
		return nil, fmt.Errorf("VM session exited before ready")
	case <-waitCtx.Done():
		s.close()
		return nil, waitCtx.Err()
	case <-time.After(5 * time.Minute):
		logf(0, "timed out after 5m waiting for VM boot (%s)", cfg.Name)
		s.close()
		return nil, fmt.Errorf("timed out waiting for VM boot")
	}
}

func (s *vmSession) alive() bool {
	if s == nil {
		return false
	}
	select {
	case <-s.doneCh:
		return false
	default:
		return true
	}
}

func (s *vmSession) close() {
	if s == nil {
		return
	}
	s.cancel()
	<-s.doneCh
	os.RemoveAll(s.tmpDir)
}

func setVMCount(raw json.RawMessage, count int) (json.RawMessage, error) {
	m := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
	}
	m["count"] = count
	return json.Marshal(m)
}

// SetConfigs updates VM0/VM1 config paths and shuts down any old VM sessions.
func (r *Runner) SetConfigs(cfg0, cfg1 string) {
	r.mu.Lock()
	r.Cfg0, r.Cfg1 = cfg0, cfg1
	s0, s1 := r.vm0, r.vm1
	r.vm0, r.vm1 = nil, nil
	r.mu.Unlock()

	r.logLine(fmt.Sprintf("[runner] updated configs: vm0=%s vm1=%s", cfg0, cfg1))
	closePair(s0, s1)
}

// Close shuts down any running VM0/VM1 sessions.
func (r *Runner) Close() {
	r.mu.Lock()
	s0, s1 := r.vm0, r.vm1
	r.vm0, r.vm1 = nil, nil
	r.mu.Unlock()

	if s0 != nil || s1 != nil {
		r.logLine("[runner] shutting down VM0 & VM1")
		closePair(s0, s1)
	}
}

func closePair(s0, s1 *vmSession) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); s0.close() }()
	go func() { defer wg.Done(); s1.close() }()
	wg.Wait()
}

func (r *Runner) ensureStarted(ctx context.Context) (*vmSession, *vmSession, error) {
	r.mu.Lock()
	if r.Cfg0 == "" || r.Cfg1 == "" {
		r.mu.Unlock()
		return nil, nil, fmt.Errorf("set configs first: /cfg <cfg0.cfg> <cfg1.cfg>")
	}
	if r.vm0.alive() && r.vm1.alive() {
		s0, s1 := r.vm0, r.vm1
		r.mu.Unlock()
		return s0, s1, nil
	}

	cfg0, cfg1 := r.Cfg0, r.Cfg1
	snap, vmCount, verbose := r.Snapshot, r.VMCount, r.Verbose
	boot0, boot1 := !r.vm0.alive(), !r.vm1.alive()
	old0, old1 := (*vmSession)(nil), (*vmSession)(nil)
	if boot0 {
		old0, r.vm0 = r.vm0, nil
	}
	if boot1 {
		old1, r.vm1 = r.vm1, nil
	}
	r.mu.Unlock()

	closePair(old0, old1)

	makeLogf := func(side int) aflow.LogFunc {
		tag := fmt.Sprintf("[VM%d] ", side)
		return func(v int, msg string, args ...any) {
			if v <= 1 || verbose {
				r.logLine(tag + fmt.Sprintf(msg, args...))
			}
		}
	}

	r.status("booting VM0 & VM1...")
	var s0, s1 *vmSession
	var err0, err1 error
	var wg sync.WaitGroup
	if boot0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s0, err0 = startSession(r.BaseCtx, ctx, cfg0, snap, vmCount, makeLogf(0), r.status)
		}()
	}
	if boot1 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s1, err1 = startSession(r.BaseCtx, ctx, cfg1, snap, vmCount, makeLogf(1), r.status)
		}()
	}
	wg.Wait()

	r.mu.Lock()
	defer r.mu.Unlock()
	if boot0 && err0 == nil {
		r.vm0 = s0
	}
	if boot1 && err1 == nil {
		r.vm1 = s1
	}
	if err0 != nil {
		return nil, nil, fmt.Errorf("VM0: %w", err0)
	}
	if err1 != nil {
		return nil, nil, fmt.Errorf("VM1: %w", err1)
	}
	return r.vm0, r.vm1, nil
}

// RerunBatch runs logs on the persistent VM0 & VM1 pools and calls onResult
// asynchronously as each program finishes on both VMs.
//
// Programs are fed through a worker pool with one worker per VM slot instead of being queued
// all at once. Otherwise every program would sit in the aflow queue with its timeout already
// running, and a canceled batch would leave its programs queued, so the VMs would keep
// executing canceled work before the next rerun. Now /cancel stops feeding immediately and at
// most one in-flight program per slot (VM x executor proc) finishes in the background.
func (r *Runner) RerunBatch(ctx context.Context, logs []*CrashLog, onResult func(*CrashLog, RerunResult)) error {
	r.logLine(fmt.Sprintf("[rerun] batch start: %d program(s), snapshot=%v", len(logs), r.Snapshot))
	s0, s1, err := r.ensureStarted(ctx)
	if err != nil {
		r.logLine(fmt.Sprintf("[rerun] failed to start VMs: %v", err))
		for _, cl := range logs {
			onResult(cl, RerunResult{Err0: err, Err1: err})
		}
		return err
	}

	workers := max(s0.slots, s1.slots, 1)
	jobs := make(chan *CrashLog)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for cl := range jobs {
				onResult(cl, r.runPair(ctx, s0, s1, cl))
			}
		}()
	}
	fed := 0
feed:
	for _, cl := range logs {
		select {
		case jobs <- cl:
			fed++
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() != nil {
		r.logLine(fmt.Sprintf("[rerun] batch canceled: %d/%d program(s) submitted", fed, len(logs)))
		return ctx.Err()
	}
	r.logLine(fmt.Sprintf("[rerun] batch complete: %d program(s), %d worker(s)", len(logs), workers))
	return nil
}

func (r *Runner) runPair(ctx context.Context, s0, s1 *vmSession, cl *CrashLog) RerunResult {
	p0, err0 := s0.target.Deserialize([]byte(cl.ProgramText()), prog.NonStrict)
	p1, err1 := s1.target.Deserialize([]byte(cl.ProgramText()), prog.NonStrict)
	if err0 != nil || err1 != nil {
		r.logLine(fmt.Sprintf("[rerun] deserialize failed for %s/%s: err0=%v err1=%v", cl.Bucket, cl.LogName, err0, err1))
		return RerunResult{Err0: err0, Err1: err1}
	}
	r.logLine(fmt.Sprintf("[rerun] submitting %s/%s (%d calls)", cl.Bucket, cl.LogName, len(p0.Calls)))

	var rr RerunResult
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		rr.Res0, rr.Err0 = submitOne(ctx, s0, p0)
	}()
	go func() {
		defer wg.Done()
		rr.Res1, rr.Err1 = submitOne(ctx, s1, p1)
	}()
	wg.Wait()

	r.logLine(fmt.Sprintf("[rerun] finished %s/%s -> %s (err0=%v err1=%v)",
		cl.Bucket, cl.LogName, rerunStatus(cl, rr), rr.Err0, rr.Err1))
	return rr
}

func submitOne(ctx context.Context, s *vmSession, p *prog.Prog) (*queue.Result, error) {
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	resCh := make(chan *queue.Result, 1)
	s.rm.SubmitAsync(p, func(res *queue.Result) {
		resCh <- res
	})
	select {
	case res := <-resCh:
		return res, nil
	case <-s.doneCh:
		if s.err != nil {
			return nil, s.err
		}
		return nil, fmt.Errorf("VM session stopped")
	case <-runCtx.Done():
		return nil, runCtx.Err()
	}
}

// rerunStatus classifies a rerun result:
//   - "EXACT": VM0 != VM1, matching the log's first mismatch (same call index & errnos)
//   - "SHIFT": VM0 != VM1, but at a different call or with different errnos than the log
//   - "FLAKY": VM0 == VM1 on all completed calls (mismatch did not reproduce)
//   - "ERR":   execution error or missing call info
func rerunStatus(cl *CrashLog, rr RerunResult) string {
	if rr.Err0 != nil || rr.Err1 != nil ||
		rr.Res0 == nil || rr.Res1 == nil ||
		rr.Res0.Info == nil || rr.Res1.Info == nil {
		return "ERR"
	}
	c0, c1 := rr.Res0.Info.Calls, rr.Res1.Info.Calls
	n := min(len(c0), len(c1))
	firstIdx := -1
	for i := range n {
		e0, e1 := c0[i].Error, c1[i].Error
		if e0 != 999 && e1 != 999 && e0 != e1 {
			firstIdx = i
			break
		}
	}
	if firstIdx == -1 {
		return "FLAKY"
	}
	if cl != nil && cl.FirstMismatch != nil &&
		firstIdx == cl.FirstMismatch.Index &&
		int(c0[firstIdx].Error) == cl.FirstMismatch.Errno0 &&
		int(c1[firstIdx].Error) == cl.FirstMismatch.Errno1 {
		return "EXACT"
	}
	return "SHIFT"
}

func formatRerun(cl *CrashLog, rr RerunResult, side int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n--- LIVE RERUN (%s) ---\n", rerunStatus(cl, rr))

	res, err := rr.Res0, rr.Err0
	other := rr.Res1
	if side == 1 {
		res, err = rr.Res1, rr.Err1
		other = rr.Res0
	}
	if err != nil {
		fmt.Fprintf(&b, "error: %v\n", err)
		return b.String()
	}
	if res == nil {
		b.WriteString("no execution result\n")
		return b.String()
	}
	if res.Info == nil {
		fmt.Fprintf(&b, "no execution info (status=%v err=%v)\n", res.Status, res.Err)
		return b.String()
	}

	for i, ci := range res.Info.Calls {
		prefix := "    "
		if other != nil && other.Info != nil && i < len(other.Info.Calls) {
			oe := other.Info.Calls[i].Error
			if ci.Error != 999 && oe != 999 && ci.Error != oe {
				prefix = ">>> "
			}
		}
		name := fmt.Sprintf("call#%d", i)
		if i < len(cl.Calls) {
			name = cl.Calls[i].Variant
		}
		fmt.Fprintf(&b, "%s[%d] %s -> errno=%s flags=%s\n",
			prefix, i, name, formatErrno(int(ci.Error)), formatFlags(ci.Flags))
	}
	if len(res.Output) > 0 {
		fmt.Fprintf(&b, "\nOutput:\n%s\n", string(res.Output))
	}
	return b.String()
}
