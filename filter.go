package main

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/google/syzkaller/pkg/flatrpc"
)

var builtinFilters = []string{
	"flip",
	"blocked",
	"unfinished",
	"ok-vs-err",
	"err-vs-err",
	"single",
	"exact",
	"shift",
	"flaky",
	"err",
}

type flipKey struct {
	variant string
	e0, e1  int
}

// FilterCtx holds dataset-wide facts needed by filters (such as flip detection and rerun results).
type FilterCtx struct {
	flips        map[flipKey]bool
	variantCount map[string]int
	reruns       map[string]RerunResult
}

func NewFilterCtx(logs []*CrashLog, reruns map[string]RerunResult) *FilterCtx {
	seen := map[flipKey]bool{}
	counts := map[string]int{}
	for _, cl := range logs {
		m := cl.FirstMismatch
		seen[flipKey{m.Variant, m.Errno0, m.Errno1}] = true
		counts[m.Variant]++
	}
	flips := map[flipKey]bool{}
	for k := range seen {
		if k.e0 != k.e1 && seen[flipKey{k.variant, k.e1, k.e0}] {
			flips[k] = true
		}
	}
	return &FilterCtx{flips: flips, variantCount: counts, reruns: reruns}
}

// FilterExpr is a parsed boolean filter expression with precedence: () > ! > ^ (AND) > | (OR).
type FilterExpr struct {
	raw   string
	op    byte // 0 = atom, '|' = or, '^' = and, '!' = not
	atom  string
	left  *FilterExpr
	right *FilterExpr
}

func (e *FilterExpr) Eval(cl *CrashLog, ctx *FilterCtx) bool {
	if e == nil {
		return true
	}
	switch e.op {
	case '|':
		return e.left.Eval(cl, ctx) || e.right.Eval(cl, ctx)
	case '^':
		return e.left.Eval(cl, ctx) && e.right.Eval(cl, ctx)
	case '!':
		return !e.left.Eval(cl, ctx)
	default:
		return matchOne(e.atom, cl, ctx)
	}
}

type FilterState struct {
	Only      *FilterExpr
	Hide      *FilterExpr
	Highlight *FilterExpr
}

func (fs *FilterState) Clear() {
	fs.Only = nil
	fs.Hide = nil
	fs.Highlight = nil
}

func (fs *FilterState) Visible(cl *CrashLog, ctx *FilterCtx) bool {
	if fs.Only != nil && !fs.Only.Eval(cl, ctx) {
		return false
	}
	if fs.Hide != nil && fs.Hide.Eval(cl, ctx) {
		return false
	}
	return true
}

func (fs *FilterState) Highlighted(cl *CrashLog, ctx *FilterCtx) bool {
	return fs.Highlight != nil && fs.Highlight.Eval(cl, ctx)
}

func (fs *FilterState) Summary() string {
	var parts []string
	if fs.Only != nil {
		parts = append(parts, "only:"+fs.Only.raw)
	}
	if fs.Hide != nil {
		parts = append(parts, "hide:"+fs.Hide.raw)
	}
	if fs.Highlight != nil {
		parts = append(parts, "highlight:"+fs.Highlight.raw)
	}
	return strings.Join(parts, " ")
}

// ParseFilterExpr parses a boolean expression with operators ^ (AND), | (OR), ! (NOT), and ().
// An empty string returns (nil, nil).
func ParseFilterExpr(s string) (*FilterExpr, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return nil, nil
	}
	p := &exprParser{toks: tokenizeFilter(raw)}
	expr, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.toks) {
		return nil, fmt.Errorf("unexpected token %q", p.toks[p.pos])
	}
	expr.raw = raw
	return expr, nil
}

func tokenizeFilter(s string) []string {
	var toks []string
	i := 0
	for i < len(s) {
		if unicode.IsSpace(rune(s[i])) {
			i++
			continue
		}
		if strings.ContainsRune("^|()!", rune(s[i])) {
			toks = append(toks, s[i:i+1])
			i++
			continue
		}
		start := i
		for i < len(s) && !unicode.IsSpace(rune(s[i])) && !strings.ContainsRune("^|()!", rune(s[i])) {
			i++
		}
		toks = append(toks, strings.ToLower(s[start:i]))
	}
	return toks
}

type exprParser struct {
	toks []string
	pos  int
}

func (p *exprParser) peek() string {
	if p.pos >= len(p.toks) {
		return ""
	}
	return p.toks[p.pos]
}

// orExpr := andExpr ( '|' andExpr )*
func (p *exprParser) parseOr() (*FilterExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek() == "|" {
		p.pos++
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &FilterExpr{op: '|', left: left, right: right}
	}
	return left, nil
}

// andExpr := notExpr ( '^' notExpr )*
func (p *exprParser) parseAnd() (*FilterExpr, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.peek() == "^" {
		p.pos++
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = &FilterExpr{op: '^', left: left, right: right}
	}
	return left, nil
}

// notExpr := '!' notExpr | primary
func (p *exprParser) parseNot() (*FilterExpr, error) {
	if p.peek() == "!" {
		p.pos++
		sub, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return &FilterExpr{op: '!', left: sub}, nil
	}
	return p.parsePrimary()
}

// primary := '(' orExpr ')' | ATOM
func (p *exprParser) parsePrimary() (*FilterExpr, error) {
	tok := p.peek()
	if tok == "" {
		return nil, fmt.Errorf("unexpected end of expression")
	}
	if tok == "(" {
		p.pos++
		expr, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("missing ')'")
		}
		p.pos++
		return expr, nil
	}
	if tok == ")" || tok == "^" || tok == "|" {
		return nil, fmt.Errorf("unexpected %q", tok)
	}
	p.pos++
	return &FilterExpr{atom: tok}, nil
}

func matchOne(f string, cl *CrashLog, ctx *FilterCtx) bool {
	m := cl.FirstMismatch
	switch f {
	case "flip":
		return ctx.flips[flipKey{m.Variant, m.Errno0, m.Errno1}]
	case "blocked":
		return m.Flags0&flatrpc.CallFlagBlocked != 0 || m.Flags1&flatrpc.CallFlagBlocked != 0
	case "unfinished":
		return m.Flags0&flatrpc.CallFlagFinished == 0 || m.Flags1&flatrpc.CallFlagFinished == 0
	case "ok-vs-err":
		return (m.Errno0 == 0) != (m.Errno1 == 0)
	case "err-vs-err":
		return m.Errno0 != 0 && m.Errno1 != 0
	case "single":
		return ctx.variantCount[m.Variant] == 1
	case "exact", "shift", "flaky", "err":
		rr, ok := ctx.reruns[cl.FilePath]
		return ok && strings.EqualFold(rerunStatus(cl, rr), f)
	default:
		hay := strings.ToLower(fmt.Sprintf("%s %s %s %s %s %s",
			m.BaseCall, m.Variant, cl.Bucket, cl.LogName,
			formatErrno(m.Errno0), formatErrno(m.Errno1)))
		return strings.Contains(hay, f)
	}
}
