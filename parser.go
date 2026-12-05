package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/image"
	"github.com/google/syzkaller/pkg/manager"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

type CallResult struct {
	Index      int
	RawCall    string
	Variant    string
	BaseCall   string
	IsMismatch bool
	Errno0     int
	Errno1     int
	Flags0     flatrpc.CallFlag
	Flags1     flatrpc.CallFlag
}

type CrashLog struct {
	Bucket        string
	LogName       string
	LogIndex      int
	FilePath      string
	Kernel0       string
	Kernel1       string
	Calls         []CallResult
	FirstMismatch *CallResult
	Prog          *prog.Prog
	Output0       string
	Output1       string
}

var (
	reBetween   = regexp.MustCompile(`^Between:\s+Kernel\s+\d+\s+\(([^)]+)\)\s+and\s+Kernel\s+\d+\s+\(([^)]+)\)`)
	reCallLine  = regexp.MustCompile(`^(>>>|   )\s+\[(\d+)\]\s+(.+)$`)
	reResSingle = regexp.MustCompile(`^\s+Result:\s+errno=(-?\d+),\s+flags=0x([0-9a-fA-F]+)`)
	reResK0         = regexp.MustCompile(`^>>>\s+┌─\s+([^:]+):\s+errno=(-?\d+),\s+flags=0x([0-9a-fA-F]+)`)
	reResK1         = regexp.MustCompile(`^>>>\s+└─\s+([^:]+):\s+errno=(-?\d+),\s+flags=0x([0-9a-fA-F]+)`)
	reCompressedB64 = regexp.MustCompile(`"\$([A-Za-z0-9+/=]+)"`)
)

// decompressB64InCall replaces syzkaller's "$<base64(zlib(data))>" literals with
// the decoded string (capped for TUI safety) and exact uncompressed byte count.
func decompressB64InCall(raw string) string {
	return reCompressedB64.ReplaceAllStringFunc(raw, func(match string) string {
		b64 := match[2 : len(match)-1] // strip leading "$ and trailing "
		zbytes, err := image.DecodeB64([]byte(b64))
		if err != nil {
			return match
		}
		data := zbytes
		if zr, err := zlib.NewReader(bytes.NewReader(zbytes)); err == nil {
			if dec, err := io.ReadAll(zr); err == nil {
				data = dec
			}
			zr.Close()
		}
		const previewCap = 256
		if len(data) <= previewCap {
			return fmt.Sprintf("<%d bytes: %s>", len(data), strconv.Quote(string(data)))
		}
		return fmt.Sprintf("<%d bytes: %s... (first %d bytes)>", len(data), strconv.Quote(string(data[:previewCap])), previewCap)
	})
}

// ParseCrashesDir loads syz-verifier crash logs from a workdir, workdir/crashes, or standalone crashes dir.
func ParseCrashesDir(dir string, target *prog.Target) ([]*CrashLog, error) {
	type logFile struct {
		bucket string
		name   string
		index  int
		path   string
	}
	var files []logFile

	clean := filepath.Clean(dir)
	var workdir string
	if osutil.IsExist(filepath.Join(clean, "crashes")) {
		workdir = clean
	} else if filepath.Base(clean) == "crashes" {
		workdir = filepath.Dir(clean)
	}

	if workdir != "" {
		cs := manager.ReadCrashStore(workdir)
		bugs, err := cs.BugList()
		if err != nil {
			return nil, err
		}
		for _, b := range bugs {
			info, err := cs.BugInfo(b.ID, false)
			if err != nil {
				continue
			}
			for _, c := range info.Crashes {
				files = append(files, logFile{
					bucket: b.ID,
					name:   filepath.Base(c.Log),
					index:  c.Index,
					path:   filepath.Join(workdir, c.Log),
				})
			}
		}
	} else {
		buckets, err := osutil.ListDir(clean)
		if err != nil {
			return nil, err
		}
		for _, bucket := range buckets {
			bdir := filepath.Join(clean, bucket)
			entries, err := osutil.ListDir(bdir)
			if err != nil {
				continue
			}
			for _, name := range entries {
				if !strings.HasPrefix(name, "log") {
					continue
				}
				idx, err := strconv.Atoi(name[3:])
				if err != nil {
					continue
				}
				files = append(files, logFile{
					bucket: bucket,
					name:   name,
					index:  idx,
					path:   filepath.Join(bdir, name),
				})
			}
		}
	}

	var logs []*CrashLog
	for _, lf := range files {
		if cl := parseLogFile(lf.path, lf.bucket, lf.name, lf.index, target); cl != nil {
			logs = append(logs, cl)
		}
	}
	slices.SortFunc(logs, func(a, b *CrashLog) int {
		if a.Bucket != b.Bucket {
			return strings.Compare(a.Bucket, b.Bucket)
		}
		return a.LogIndex - b.LogIndex
	})
	return logs, nil
}

func parseLogFile(path, bucket, logName string, logIdx int, target *prog.Target) *CrashLog {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	cl := &CrashLog{
		Bucket:   bucket,
		LogName:  logName,
		LogIndex: logIdx,
		FilePath: path,
		Kernel0:  "vm0",
		Kernel1:  "vm1",
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var cur *CallResult
	inOutputs := false
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if m := reBetween.FindStringSubmatch(line); m != nil {
			cl.Kernel0, cl.Kernel1 = m[1], m[2]
			continue
		}
		if strings.HasPrefix(line, "Kernel Outputs:") {
			inOutputs = true
			continue
		}
		if inOutputs {
			t := strings.TrimSpace(line)
			if rest, ok := strings.CutPrefix(t, cl.Kernel0+":"); ok {
				cl.Output0 = strings.TrimSpace(rest)
			} else if rest, ok := strings.CutPrefix(t, cl.Kernel1+":"); ok {
				cl.Output1 = strings.TrimSpace(rest)
			}
			continue
		}
		if m := reCallLine.FindStringSubmatch(line); m != nil {
			idx, _ := strconv.Atoi(m[2])
			variant, base := fallbackCallNames(m[3])
			cl.Calls = append(cl.Calls, CallResult{
				Index:      idx,
				RawCall:    m[3],
				Variant:    variant,
				BaseCall:   base,
				IsMismatch: m[1] == ">>>",
			})
			cur = &cl.Calls[len(cl.Calls)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if m := reResSingle.FindStringSubmatch(line); m != nil {
			e, _ := strconv.Atoi(m[1])
			fl, _ := strconv.ParseUint(m[2], 16, 8)
			cur.Errno0, cur.Errno1 = e, e
			cur.Flags0, cur.Flags1 = flatrpc.CallFlag(fl), flatrpc.CallFlag(fl)
		} else if m := reResK0.FindStringSubmatch(line); m != nil {
			e, _ := strconv.Atoi(m[2])
			fl, _ := strconv.ParseUint(m[3], 16, 8)
			cur.Errno0, cur.Flags0 = e, flatrpc.CallFlag(fl)
		} else if m := reResK1.FindStringSubmatch(line); m != nil {
			e, _ := strconv.Atoi(m[2])
			fl, _ := strconv.ParseUint(m[3], 16, 8)
			cur.Errno1, cur.Flags1 = e, flatrpc.CallFlag(fl)
		}
	}

	// Use syzkaller's prog.Target to deserialize calls and resolve exact Meta.Name / Meta.CallName.
	if target != nil && len(cl.Calls) > 0 {
		if p, err := target.Deserialize([]byte(cl.ProgramText()), prog.NonStrict); err == nil {
			cl.Prog = p
			if len(p.Calls) == len(cl.Calls) {
				for i, c := range p.Calls {
					cl.Calls[i].Variant = c.Meta.Name
					cl.Calls[i].BaseCall = c.Meta.CallName
				}
			}
		}
	}

	for i := range cl.Calls {
		if cl.Calls[i].IsMismatch {
			cl.FirstMismatch = &cl.Calls[i]
			break
		}
	}
	if cl.FirstMismatch == nil {
		return nil
	}
	return cl
}

func fallbackCallNames(raw string) (variant, base string) {
	s := strings.TrimSpace(raw)
	if lhs, rhs, ok := strings.Cut(s, " = "); ok && !strings.ContainsAny(lhs, "()") {
		s = strings.TrimSpace(rhs)
	}
	variant, _, _ = strings.Cut(s, "(")
	variant = strings.TrimSpace(variant)
	base, _, _ = strings.Cut(variant, "$")
	return variant, base
}

func (cl *CrashLog) ProgramText() string {
	var b strings.Builder
	for _, c := range cl.Calls {
		b.WriteString(c.RawCall)
		b.WriteByte('\n')
	}
	return b.String()
}

func formatErrno(e int) string {
	switch e {
	case 0:
		return "0 (ok)"
	case 999:
		return "999 (incomplete)"
	}
	if e > 0 {
		return fmt.Sprintf("%d (%s)", e, syscall.Errno(e).Error())
	}
	return strconv.Itoa(e)
}

func formatFlags(f flatrpc.CallFlag) string {
	order := []flatrpc.CallFlag{
		flatrpc.CallFlagExecuted,
		flatrpc.CallFlagFinished,
		flatrpc.CallFlagBlocked,
		flatrpc.CallFlagFaultInjected,
		flatrpc.CallFlagCoverageOverflow,
	}
	var names []string
	for _, bit := range order {
		if f&bit != 0 {
			names = append(names, flatrpc.EnumNamesCallFlag[bit])
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, "|")
}
