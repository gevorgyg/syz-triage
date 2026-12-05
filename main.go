package main

import (
	"context"
	"flag"
	"fmt"
	golog "log"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/prog"
	"github.com/rivo/tview"
)

var commands = []string{
	"/only ",
	"/show-only ",
	"/highlight ",
	"/hide ",
	"/clear",
	"/decompress-base64",
	"/rerun",
	"/cancel",
	"/reboot",
	"/cfg ",
	"/open ",
	"/help",
	"/quit",
}

type App struct {
	app    *tview.Application
	tree   *tview.TreeView
	vm0    *tview.TextView
	vm1    *tview.TextView
	cmdBar *tview.InputField

	ctx    context.Context
	cancel context.CancelFunc

	crashesDir  string
	target      *prog.Target
	runner      *Runner
	logFilePath string

	logs      []*CrashLog
	filterCtx *FilterCtx
	filters   FilterState

	selectedNode *tview.TreeNode
	selected     *CrashLog
	leafNodes    map[string]*tview.TreeNode // CrashLog.FilePath -> tree leaf
	rerunCache   map[string]RerunResult
	rerunning    bool
	rerunCancel  context.CancelFunc

	layout        *tview.Flex
	zoomed        *tview.TextView // VM column shown fullscreen without border (for copying), or nil
	decompressB64 bool
}

func main() {
	flagCfg0 := flag.String("cfg0", "", "syzkaller config for VM0 (used by rerun)")
	flagCfg1 := flag.String("cfg1", "", "syzkaller config for VM1 (used by rerun)")
	flagTarget := flag.String("target", "linux/amd64", "syzkaller target OS/arch")
	flagSnapshot := flag.Bool("snapshot", true, "run each program from a fresh QEMU snapshot (slower one-time boot; -snapshot=false reuses VM state between programs)")
	flagVMs := flag.Int("vms", 0, "override vm.count per kernel for parallel fan-out (0 = use config value)")
	flagVerbose := flag.Bool("verbose", false, "write verbose VM/execution logs to <unix-time>.log")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: syz-triage [flags] <crashes-dir>\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}

	_, _, _, target, _, err := mgrconfig.SplitTarget(*flagTarget)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid target %q: %v\n", *flagTarget, err)
		os.Exit(1)
	}

	var logFile *os.File
	logFilePath := ""
	if *flagVerbose {
		logFilePath = fmt.Sprintf("%d.log", time.Now().Unix())
		logFile, err = os.OpenFile(logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open logfile %q: %v\n", logFilePath, err)
			os.Exit(1)
		}
		defer logFile.Close()
		// Turn up syzkaller pkg/log verbosity so VM boot / RPC / snapshot steps are recorded.
		_ = flag.Set("vv", "2")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runner := &Runner{
		BaseCtx:  ctx,
		Cfg0:     *flagCfg0,
		Cfg1:     *flagCfg1,
		Snapshot: *flagSnapshot,
		VMCount:  *flagVMs,
		Verbose:  *flagVerbose,
		LogFile:  logFile,
	}
	defer runner.Close()

	// Route syzkaller pkg/log output into runner (and -logfile if --verbose) instead of terminal stderr.
	golog.SetOutput(runner)

	a := &App{
		app:         tview.NewApplication(),
		ctx:         ctx,
		cancel:      cancel,
		crashesDir:  flag.Arg(0),
		target:      target,
		runner:      runner,
		logFilePath: logFilePath,
		leafNodes:   map[string]*tview.TreeNode{},
		rerunCache:  map[string]RerunResult{},
	}
	// Show VM boot / snapshot setup progress instead of a silent "Rerunning 0/N".
	runner.Status = func(msg string) {
		a.app.QueueUpdateDraw(func() {
			a.setNotice(msg + " (/cancel to stop)")
		})
	}

	if err := a.load(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	a.buildUI()
	if err := a.app.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "tui error: %v\n", err)
		os.Exit(1)
	}
}

func (a *App) quit() {
	a.cancel()
	a.app.Stop()
}

func (a *App) load() error {
	logs, err := ParseCrashesDir(a.crashesDir, a.target)
	if err != nil {
		return err
	}
	a.logs = logs
	a.filterCtx = NewFilterCtx(logs, a.rerunCache)
	return nil
}

func (a *App) buildUI() {
	a.tree = tview.NewTreeView()
	a.tree.SetBorder(true)

	a.vm0 = tview.NewTextView().SetScrollable(true).SetWrap(true)
	a.vm0.SetBorder(true).SetTitle(" VM0 ")

	a.vm1 = tview.NewTextView().SetScrollable(true).SetWrap(true)
	a.vm1.SetBorder(true).SetTitle(" VM1 ")

	a.cmdBar = tview.NewInputField().SetLabel("> ")
	cmdTitle := " Command (/help | r=rerun | Tab=pane | z=zoom | q=quit) "
	if a.logFilePath != "" {
		cmdTitle = fmt.Sprintf(" Command (log: %s | r=rerun | z=zoom | q=quit) ", a.logFilePath)
	}
	a.cmdBar.SetBorder(true).SetTitle(cmdTitle)
	a.cmdBar.SetAutocompleteFunc(autocomplete)
	a.cmdBar.SetDoneFunc(func(key tcell.Key) {
		if key == tcell.KeyEnter {
			line := strings.TrimSpace(a.cmdBar.GetText())
			a.cmdBar.SetText("")
			a.app.SetFocus(a.tree)
			if line != "" {
				a.execCommand(line)
			}
		} else if key == tcell.KeyEscape {
			a.cmdBar.SetText("")
			a.app.SetFocus(a.tree)
		}
	})

	a.tree.SetChangedFunc(func(node *tview.TreeNode) {
		a.selectedNode = node
		if cl := firstLog(node); cl != nil {
			a.selected = cl
			a.renderColumns(cl)
		}
	})
	a.tree.SetSelectedFunc(func(node *tview.TreeNode) {
		if len(node.GetChildren()) > 0 {
			node.SetExpanded(!node.IsExpanded())
		}
	})

	a.app.SetInputCapture(func(ev *tcell.EventKey) *tcell.EventKey {
		if a.app.GetFocus() == a.cmdBar {
			return ev
		}
		switch ev.Key() {
		case tcell.KeyTab:
			switch a.app.GetFocus() {
			case a.tree:
				a.app.SetFocus(a.vm0)
			case a.vm0:
				a.app.SetFocus(a.vm1)
			case a.vm1:
				a.app.SetFocus(a.cmdBar)
			default:
				a.app.SetFocus(a.tree)
			}
			return nil
		case tcell.KeyRune:
			switch ev.Rune() {
			case '/':
				a.app.SetFocus(a.cmdBar)
				a.cmdBar.SetText("/")
				return nil
			case 'r':
				a.triggerRerun()
				return nil
			case 'z':
				a.toggleZoom()
				return nil
			case 'q':
				a.quit()
				return nil
			}
		}
		return ev
	})

	cols := tview.NewFlex().
		AddItem(a.tree, 0, 1, true).
		AddItem(a.vm0, 0, 1, false).
		AddItem(a.vm1, 0, 1, false)

	a.layout = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(cols, 0, 1, true).
		AddItem(a.cmdBar, 3, 0, false)

	a.rebuildTree()
	// Mouse is intentionally NOT enabled so the terminal can select/copy text.
	a.app.SetRoot(a.layout, true).SetFocus(a.tree)
}

// toggleZoom shows the focused VM column fullscreen without a border,
// so terminal text selection copies only that column.
func (a *App) toggleZoom() {
	if a.zoomed != nil {
		a.zoomed.SetBorder(true)
		a.app.SetRoot(a.layout, true).SetFocus(a.zoomed)
		a.zoomed = nil
		return
	}
	switch a.app.GetFocus() {
	case a.vm0:
		a.zoomed = a.vm0
	case a.vm1:
		a.zoomed = a.vm1
	default:
		return // Tab to VM0 or VM1 first
	}
	a.zoomed.SetBorder(false)
	a.app.SetRoot(a.zoomed, true)
}

func (a *App) leafLabel(cl *CrashLog) string {
	m := cl.FirstMismatch
	label := fmt.Sprintf("%s: %s vs %s", cl.LogName, formatErrno(m.Errno0), formatErrno(m.Errno1))
	if rr, ok := a.rerunCache[cl.FilePath]; ok {
		label += " [" + rerunStatus(cl, rr) + "]"
	}
	return label
}

func (a *App) rebuildTree() {
	// Group visible logs: BaseCall -> Variant -> []*CrashLog.
	byBase := map[string]map[string][]*CrashLog{}
	shown := 0
	for _, cl := range a.logs {
		if !a.filters.Visible(cl, a.filterCtx) {
			continue
		}
		shown++
		m := cl.FirstMismatch
		if byBase[m.BaseCall] == nil {
			byBase[m.BaseCall] = map[string][]*CrashLog{}
		}
		byBase[m.BaseCall][m.Variant] = append(byBase[m.BaseCall][m.Variant], cl)
	}

	a.leafNodes = map[string]*tview.TreeNode{}
	root := tview.NewTreeNode(fmt.Sprintf("crashes (%d)", shown)).SetExpanded(true)
	rootHL := false
	bases := make([]string, 0, len(byBase))
	for b := range byBase {
		bases = append(bases, b)
	}
	slices.Sort(bases)

	for _, base := range bases {
		variants := make([]string, 0, len(byBase[base]))
		baseCount := 0
		for v, list := range byBase[base] {
			variants = append(variants, v)
			baseCount += len(list)
		}
		slices.Sort(variants)

		baseNode := tview.NewTreeNode(fmt.Sprintf("%s (%d)", base, baseCount)).SetExpanded(false)
		baseHL := false

		for _, variant := range variants {
			list := byBase[base][variant]
			varNode := tview.NewTreeNode(fmt.Sprintf("%s (%d)", variant, len(list))).SetExpanded(false)
			varHL := false

			for _, cl := range list {
				leaf := tview.NewTreeNode(a.leafLabel(cl)).SetReference(cl)
				a.leafNodes[cl.FilePath] = leaf
				if a.filters.Highlighted(cl, a.filterCtx) {
					leaf.SetColor(tcell.ColorYellow)
					varHL = true
					baseHL = true
				}
				varNode.AddChild(leaf)
			}
			if varHL {
				varNode.SetColor(tcell.ColorYellow)
			}
			baseNode.AddChild(varNode)
		}
		if baseHL {
			baseNode.SetColor(tcell.ColorYellow)
			rootHL = true
		}
		root.AddChild(baseNode)
	}
	if rootHL {
		root.SetColor(tcell.ColorYellow)
	}

	title := fmt.Sprintf(" Crashes (%d/%d) ", shown, len(a.logs))
	if fs := a.filters.Summary(); fs != "" {
		title = fmt.Sprintf(" Crashes (%d/%d) [%s] ", shown, len(a.logs), fs)
	}
	a.tree.SetTitle(title)
	a.tree.SetRoot(root)

	if len(root.GetChildren()) > 0 {
		a.tree.SetCurrentNode(root)
		a.selectedNode = root
		if cl := firstLog(root); cl != nil {
			a.selected = cl
			a.renderColumns(cl)
		}
	} else {
		a.selectedNode = nil
		a.selected = nil
		a.vm0.SetText("(no matching crashes)")
		a.vm1.SetText("(no matching crashes)")
	}
}

func firstLog(node *tview.TreeNode) *CrashLog {
	if node == nil {
		return nil
	}
	if cl, ok := node.GetReference().(*CrashLog); ok {
		return cl
	}
	for _, ch := range node.GetChildren() {
		if cl := firstLog(ch); cl != nil {
			return cl
		}
	}
	return nil
}

func collectLogs(node *tview.TreeNode) []*CrashLog {
	if node == nil {
		return nil
	}
	if cl, ok := node.GetReference().(*CrashLog); ok {
		return []*CrashLog{cl}
	}
	var out []*CrashLog
	for _, ch := range node.GetChildren() {
		out = append(out, collectLogs(ch)...)
	}
	return out
}

func (a *App) renderColumns(cl *CrashLog) {
	a.vm0.SetTitle(fmt.Sprintf(" VM0 (%s) ", cl.Kernel0))
	a.vm1.SetTitle(fmt.Sprintf(" VM1 (%s) ", cl.Kernel1))
	a.vm0.SetText(a.formatColumn(cl, 0)).ScrollToBeginning()
	a.vm1.SetText(a.formatColumn(cl, 1)).ScrollToBeginning()
}

func (a *App) formatColumn(cl *CrashLog, side int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s / %s\n\n", cl.Bucket, cl.LogName)
	for _, c := range cl.Calls {
		errno, flags := c.Errno0, c.Flags0
		if side == 1 {
			errno, flags = c.Errno1, c.Flags1
		}
		prefix := "    "
		if c.IsMismatch {
			prefix = ">>> "
		}
		raw := c.RawCall
		if a.decompressB64 {
			raw = decompressB64InCall(raw)
		}
		fmt.Fprintf(&b, "%s[%d] %s\n", prefix, c.Index, raw)
		fmt.Fprintf(&b, "    errno=%s flags=%s\n", formatErrno(errno), formatFlags(flags))
	}
	out := cl.Output0
	if side == 1 {
		out = cl.Output1
	}
	if out != "" && out != `""` {
		fmt.Fprintf(&b, "\nKernel Output:\n%s\n", out)
	}
	if rr, ok := a.rerunCache[cl.FilePath]; ok {
		b.WriteString(formatRerun(cl, rr, side))
	}
	return b.String()
}

func (a *App) triggerRerun() {
	if a.rerunning {
		a.setNotice("Rerun already in progress (use /cancel to stop)")
		return
	}
	if a.selectedNode == nil {
		return
	}
	logs := collectLogs(a.selectedNode)
	if len(logs) == 0 {
		return
	}
	runCtx, runCancel := context.WithCancel(a.ctx)
	a.rerunning = true
	a.rerunCancel = runCancel
	a.setNotice(fmt.Sprintf("Rerunning 0/%d on VM0 & VM1 (/cancel to stop)...", len(logs)))

	go func() {
		defer runCancel()
		done, exacts, shifts, flakies, errs := 0, 0, 0, 0, 0
		_ = a.runner.RerunBatch(runCtx, logs, func(cl *CrashLog, rr RerunResult) {
			if a.ctx.Err() != nil || runCtx.Err() != nil {
				return
			}
			a.app.QueueUpdateDraw(func() {
				done++
				switch rerunStatus(cl, rr) {
				case "EXACT":
					exacts++
				case "SHIFT":
					shifts++
				case "FLAKY":
					flakies++
				default:
					errs++
				}
				a.rerunCache[cl.FilePath] = rr
				if leaf, ok := a.leafNodes[cl.FilePath]; ok {
					leaf.SetText(a.leafLabel(cl))
				}
				if a.selected == cl {
					a.renderColumns(cl)
				}
				a.setNotice(fmt.Sprintf("Rerunning %d/%d (exact=%d shift=%d flaky=%d err=%d)...", done, len(logs), exacts, shifts, flakies, errs))
			})
		})
		if a.ctx.Err() != nil {
			return
		}
		canceled := runCtx.Err() != nil
		a.app.QueueUpdateDraw(func() {
			a.rerunning = false
			a.rerunCancel = nil
			if canceled {
				a.setNotice(fmt.Sprintf("Rerun canceled %d/%d (exact=%d shift=%d flaky=%d err=%d)", done, len(logs), exacts, shifts, flakies, errs))
			} else {
				a.setNotice(fmt.Sprintf("Rerun done %d/%d (exact=%d shift=%d flaky=%d err=%d)", done, len(logs), exacts, shifts, flakies, errs))
			}
		})
	}()
}

func (a *App) setNotice(msg string) {
	a.cmdBar.SetTitle(" Command - " + msg + " ")
}

func (a *App) execCommand(line string) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return
	}
	action := strings.ToLower(strings.TrimPrefix(fields[0], "/"))
	args := fields[1:]

	// Allow "show only <filters>" as an alias for "only <filters>".
	if action == "show" && len(args) > 0 && strings.ToLower(args[0]) == "only" {
		action = "only"
		args = args[1:]
	}

	switch action {
	case "only", "show-only":
		expr, err := ParseFilterExpr(strings.Join(args, " "))
		if err != nil {
			a.setNotice("Filter error: " + err.Error())
			return
		}
		a.filters.Only = expr
		a.rebuildTree()
	case "hide":
		expr, err := ParseFilterExpr(strings.Join(args, " "))
		if err != nil {
			a.setNotice("Filter error: " + err.Error())
			return
		}
		a.filters.Hide = expr
		a.rebuildTree()
	case "highlight":
		expr, err := ParseFilterExpr(strings.Join(args, " "))
		if err != nil {
			a.setNotice("Filter error: " + err.Error())
			return
		}
		a.filters.Highlight = expr
		a.rebuildTree()
	case "clear", "reset":
		a.filters.Clear()
		a.rebuildTree()
	case "decompress-base64":
		a.decompressB64 = !a.decompressB64
		if a.selected != nil {
			a.renderColumns(a.selected)
		}
		if a.decompressB64 {
			a.setNotice("Decompress base64: ON")
		} else {
			a.setNotice("Decompress base64: OFF")
		}
	case "rerun", "r":
		a.triggerRerun()
	case "cancel":
		if !a.rerunning || a.rerunCancel == nil {
			a.setNotice("No rerun in progress")
			return
		}
		a.rerunCancel()
		a.setNotice("Canceling rerun...")
	case "reboot":
		if a.rerunning {
			a.setNotice("Wait for rerun to finish before /reboot")
			return
		}
		a.setNotice("Shutting down VM0 & VM1...")
		go func() {
			a.runner.Close()
			if a.ctx.Err() != nil {
				return
			}
			a.app.QueueUpdateDraw(func() {
				a.setNotice("VMs stopped (next rerun will boot fresh VMs)")
			})
		}()
	case "cfg":
		if len(args) != 2 {
			a.setNotice("Usage: /cfg <cfg0.cfg> <cfg1.cfg>")
			return
		}
		if a.rerunning {
			a.setNotice("Wait for rerun to finish before /cfg")
			return
		}
		go a.runner.SetConfigs(args[0], args[1])
		a.setNotice("Updated VM0/VM1 configs")
	case "open":
		if len(args) != 1 {
			a.setNotice("Usage: /open <crashes-dir>")
			return
		}
		a.crashesDir = args[0]
		if err := a.load(); err != nil {
			a.setNotice("Error: " + err.Error())
			return
		}
		a.rebuildTree()
	case "help", "h":
		help := "Commands (leading / is optional):\n" +
			"  /only <expr>            Show only matching crashes (alias: /show-only, show only)\n" +
			"  /hide <expr>            Hide matching crashes\n" +
			"  /highlight <expr>       Highlight matching crashes\n" +
			"  /clear                  Clear all filters\n" +
			"  /decompress-base64      Toggle decoding \"$...\" base64/zlib blobs + byte length\n" +
			"  /rerun                  Rerun selected log or entire group on VM0 & VM1 (hotkey: r)\n" +
			"  /cancel                 Cancel the currently running rerun\n" +
			"  /reboot                 Stop persistent VMs so next rerun boots fresh\n" +
			"  /cfg <cfg0> <cfg1>      Set syzkaller configs for VM0 & VM1\n" +
			"  /open <dir>             Open another crashes directory\n" +
			"  /quit                   Quit (hotkey: q)\n\n" +
			"Filter syntax: ^ (AND), | (OR), ! (NOT), (...) grouping. Precedence: () > ! > ^ > |\n" +
			"Examples: /only (openat | ioctl) ^ !flaky   |   /hide flip | blocked | unfinished\n\n" +
			"Copying: Tab to VM0/VM1, press z (fullscreen, no border), select with mouse, z again to return.\n\n" +
			"Built-in filters: " + strings.Join(builtinFilters, ", ") + "\n" +
			"Any other token matches syscall/variant/errno/bucket text.\n" +
			"Pass an empty expression (e.g. /hide) to clear that action."
		a.vm0.SetText(help)
		a.vm1.SetText(help)
	case "quit", "q":
		a.quit()
	default:
		a.setNotice("Unknown command: " + action + " (try /help)")
	}
}

func autocomplete(current string) []string {
	if current == "" {
		return nil
	}
	lower := strings.ToLower(current)
	// After a filter action ("/hide ", "/only ", "/show-only ", "show only ", "/highlight "), suggest filter names.
	prefix := ""
	for _, p := range []string{"/only ", "only ", "/show-only ", "show-only ", "/show only ", "show only ", "/hide ", "hide ", "/highlight ", "highlight "} {
		if strings.HasPrefix(lower, p) {
			prefix = current[:len(p)]
			break
		}
	}
	if prefix != "" {
		arg := current[len(prefix):]
		partial := arg
		if sep := strings.LastIndexAny(arg, "^|()! "); sep != -1 {
			prefix += arg[:sep+1]
			partial = arg[sep+1:]
		}
		var matches []string
		for _, f := range builtinFilters {
			if strings.HasPrefix(f, strings.ToLower(partial)) {
				matches = append(matches, prefix+f)
			}
		}
		return matches
	}
	if strings.ContainsRune(current, ' ') {
		return nil
	}
	var matches []string
	for _, c := range commands {
		if strings.HasPrefix(c, lower) || strings.HasPrefix(strings.TrimPrefix(c, "/"), lower) {
			matches = append(matches, c)
		}
	}
	return matches
}
