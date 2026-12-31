// Package lint checks an sshd_config file against what a given Debian or
// Ubuntu release's sshd accepts, and against hardening best practices for
// that release.
package lint

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"sshd-config/internal/ast"
)

// Severity of a finding.
type Severity int

const (
	// Warning findings are accepted by sshd but are deprecated, redundant or
	// against best practice.
	Warning Severity = iota
	// Error findings would make sshd refuse the configuration or misread it.
	Error
)

func (s Severity) String() string {
	if s == Error {
		return "error"
	}
	return "warning"
}

// Finding codes.
const (
	CodeUnknownKeyword      = "unknown-keyword"
	CodeUnsupportedOnDistro = "unsupported-on-distro"
	CodeNotInMatch          = "not-in-match"
	CodeDeprecated          = "deprecated"
	CodeIgnored             = "ignored"
	CodeUnsupported         = "unsupported"
	CodeAlias               = "alias"
	CodeInvalidValue        = "invalid-value"
	CodeDuplicate           = "duplicate"
	CodeDuplicateSubsystem  = "duplicate-subsystem"
	CodeBadMatch            = "bad-match"
	CodeInclude             = "include"
	CodeIncludeCycle        = "include-cycle"
	CodeBestPractice        = "best-practice"
	CodeQuotes              = "quotes"
	CodeMissingArgument     = "missing-argument"
)

// Location is a range in a file. File is the path lint used for the file:
// the linted path, or an Include glob result.
type Location struct {
	File  string
	Range ast.Span
}

func (l Location) String() string { return fmt.Sprintf("%s:%d", l.File, l.Range.Start.Line) }

// Edit replaces Range in File with NewText.
type Edit struct {
	File    string
	Range   ast.Span
	NewText string
}

// Fix is a set of edits that resolves a finding. Safe fixes never change
// what sshd does: they rename an old keyword to its current name, or delete
// a line sshd already ignores.
type Fix struct {
	Title string
	Edits []Edit
	Safe  bool
}

// Finding is one problem found in a config file.
type Finding struct {
	File     string
	Line     int
	Severity Severity
	Message  string
	Range    ast.Span
	Code     string
	// Related holds other locations the finding refers to, such as the
	// earlier definition a duplicate repeats.
	Related []Location
	Fixes   []Fix
}

func (f Finding) String() string {
	return fmt.Sprintf("%s:%d: %s: %s", f.File, f.Line, f.Severity, f.Message)
}

// Options controls a lint run.
type Options struct {
	// Distro is the release to check against; nil means Any.
	Distro *Distro
	// BaseDir resolves relative Include paths. sshd resolves them against
	// /etc/ssh; it defaults to the directory of the linted file.
	BaseDir string
	// Root, when set, is prepended to absolute Include paths, so a config
	// tree copied from another host can be linted in place.
	Root string
	// Overlay holds file contents to use instead of reading from disk,
	// keyed by CanonicalPath.
	Overlay map[string][]byte
	// MaxFileBytes caps the size of included files read from disk; 0 means
	// no cap.
	MaxFileBytes int64
	// NoRelativeIncludes skips relative Include patterns with a warning,
	// for documents that have no directory to resolve them against.
	NoRelativeIncludes bool
}

const (
	// maxIncludeDepth matches sshd's SERVCONF_MAX_DEPTH.
	maxIncludeDepth = 16
	// maxIncludeMatches caps the Include glob results one run follows.
	maxIncludeMatches = 1000
	// subsystemDuplicateOK is the oldest supported OpenSSH version that
	// ignores a repeated Subsystem name instead of refusing to start.
	subsystemDuplicateOK = 906
)

// Context is where a directive applies: Block 0 is the global section and n
// the nth Match block; Keyword is the canonical keyword name.
type Context struct {
	Block   int
	Keyword string
}

// Occurrence is one walk of a directive.
type Occurrence struct {
	Location
	Context Context
}

// Include is one Include pattern argument as walked. At.Range is the span of
// the pattern argument.
type Include struct {
	At      Location
	Pattern string
	// Paths are the glob results.
	Paths []string
}

// Analysis is the result of a lint run.
type Analysis struct {
	Findings []Finding
	// Files holds every parsed file, keyed by the path lint used.
	Files    map[string]*ast.File
	Includes []Include
	// Effective is where sshd takes each non-repeatable keyword's value in
	// each context.
	Effective map[Context]Location
	// Occurrences lists every walked directive by canonical keyword name.
	Occurrences map[string][]Occurrence
	// Visits counts the walks of each directive, keyed by the directive's
	// keyword span in its canonical file.
	Visits map[Location]int
	// Canonical maps the root path and every Include glob result to its
	// CanonicalPath.
	Canonical map[string]string
}

func (a *Analysis) canonicalOf(file string) string {
	if c, ok := a.Canonical[file]; ok {
		return c
	}
	return file
}

// Reached reports whether the directive at loc was walked exactly once.
func (a *Analysis) Reached(loc Location) bool {
	return a.Visits[Location{a.canonicalOf(loc.File), loc.Range}] == 1
}

// SameLine reports whether two locations are on the same line of the same
// file, comparing files by their canonical paths.
func (a *Analysis) SameLine(x, y Location) bool {
	return a.canonicalOf(x.File) == a.canonicalOf(y.File) && x.Range.Start.Line == y.Range.Start.Line
}

// CanonicalPath returns p made absolute and clean, with symlinks resolved
// when that succeeds.
func CanonicalPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		return r
	}
	return abs
}

type source struct {
	file *ast.File
	// sev and msg say why the file wasn't read when file is nil.
	sev Severity
	msg string
}

type duplicate struct {
	finding int
	file    *ast.File
	d       *ast.Directive
}

type linter struct {
	ctx        context.Context
	d          *Distro
	opts       Options
	baseDir    string
	a          *Analysis
	subsystems map[Context]Location
	matches    int
	stack      []string
	cache      map[string]*source
	globs      int
	limitHit   bool
	cancelled  bool
	// duplicates get a delete fix once every walk is known.
	duplicates []duplicate
}

// File lints the sshd_config file at path and any files it includes.
func File(path string, opts Options) ([]Finding, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	a, err := Analyze(context.Background(), path, src, opts)
	if err != nil {
		return nil, err
	}
	return a.Findings, nil
}

// Analyze lints src as the file at path, and any files it includes. The only
// error it returns is ctx's, when ctx is done before the run finishes.
func Analyze(ctx context.Context, path string, src []byte, opts Options) (*Analysis, error) {
	l := &linter{
		ctx:  ctx,
		d:    opts.Distro,
		opts: opts,
		a: &Analysis{
			Files:       map[string]*ast.File{},
			Effective:   map[Context]Location{},
			Occurrences: map[string][]Occurrence{},
			Visits:      map[Location]int{},
			Canonical:   map[string]string{},
		},
		subsystems: map[Context]Location{},
		cache:      map[string]*source{},
	}
	if l.d == nil {
		l.d = Any
	}
	l.baseDir = opts.BaseDir
	if l.baseDir == "" {
		l.baseDir = filepath.Dir(path)
	}
	f := ast.Parse(src)
	canon := l.canon(path)
	l.cache[canon] = &source{file: f}
	l.a.Files[path] = f
	l.stack = []string{canon}
	l.config(path, f, 0, 0)
	if l.cancelled {
		return nil, ctx.Err()
	}
	l.duplicateFixes()
	return l.a, nil
}

// HasErrors reports whether any finding is an error, or, when strict is set,
// whether there are any findings at all.
func HasErrors(findings []Finding, strict bool) bool {
	for _, f := range findings {
		if strict || f.Severity == Error {
			return true
		}
	}
	return false
}

func (l *linter) done() bool {
	if !l.cancelled && l.ctx.Err() != nil {
		l.cancelled = true
	}
	return l.cancelled
}

func (l *linter) canon(file string) string {
	if c, ok := l.a.Canonical[file]; ok {
		return c
	}
	c := CanonicalPath(file)
	l.a.Canonical[file] = c
	return c
}

// report adds a finding and returns its index.
func (l *linter) report(file string, line int, rng ast.Span, sev Severity, code, format string, args ...any) int {
	l.a.Findings = append(l.a.Findings, Finding{
		File: file, Line: line, Severity: sev, Message: fmt.Sprintf(format, args...),
		Range: rng, Code: code,
	})
	return len(l.a.Findings) - 1
}

func (l *linter) addFix(i int, fix Fix) {
	l.a.Findings[i].Fixes = append(l.a.Findings[i].Fixes, fix)
}

// config lints one file. ctx is the Match context the file was included from;
// a Match block opened inside the file ends with the file, as in sshd.
func (l *linter) config(file string, f *ast.File, ctx, depth int) {
	canon := l.canon(file)
	for _, n := range f.Lines {
		if l.done() {
			return
		}
		d, ok := n.(*ast.Directive)
		if !ok {
			continue
		}
		if next, ok := l.directive(file, canon, f, d, ctx, depth); ok {
			ctx = next
		}
	}
}

// directive lints one directive. When it opens a Match block it returns the
// new context and true.
func (l *linter) directive(file, canon string, f *ast.File, d *ast.Directive, ctx, depth int) (int, bool) {
	dist := l.d
	kw := d.Keyword.Span
	at := Location{file, kw}
	l.a.Visits[Location{canon, kw}]++
	rep := func(rng ast.Span, sev Severity, code, format string, args ...any) int {
		return l.report(file, d.Num, rng, sev, code, format, args...)
	}

	if d.Err != nil {
		rep(d.Err.Span, Error, CodeQuotes, "%s: %v", d.Keyword.Text, d.Err.Err)
		return 0, false
	}
	if len(d.Args) == 0 {
		rep(kw, Error, CodeMissingArgument, "no argument after keyword %q", d.Keyword.Text)
		return 0, false
	}
	args := d.ArgValues()
	k := lookupKeyword(d.Keyword.Text)
	if k == nil {
		rep(kw, Error, CodeUnknownKeyword, "unknown keyword %q", d.Keyword.Text)
		return 0, false
	}
	if !k.availableOn(dist) {
		rep(kw, Error, CodeUnsupportedOnDistro, "%s is not supported on %s (OpenSSH %s); supported on %s",
			k.name, dist.Name, dist.OpenSSH, strings.Join(distrosWhere(k.availableOn), ", "))
		return 0, false
	}
	if ctx != 0 && !k.allowedInMatch(dist) {
		msg := fmt.Sprintf("%s is not allowed inside a Match block", k.name)
		if others := distrosWhere(k.allowedInMatch); len(others) > 0 {
			msg += fmt.Sprintf(" on %s; allowed on %s", dist.Name, strings.Join(others, ", "))
		}
		rep(kw, Error, CodeNotInMatch, "%s", msg)
		return 0, false
	}

	deleteFix := func(i int) {
		l.addFix(i, Fix{Title: "Remove " + k.name, Edits: []Edit{deleteLine(file, f, d)}, Safe: true})
	}
	switch k.status {
	case deprecated:
		deleteFix(rep(kw, Warning, CodeDeprecated, "%s is deprecated and ignored by sshd; remove it", k.name))
		return 0, false
	case ignored:
		deleteFix(rep(kw, Warning, CodeIgnored, "%s is ignored by sshd; remove it", k.name))
		return 0, false
	case unsupported:
		deleteFix(rep(kw, Warning, CodeUnsupported, "%s is not supported by the Debian and Ubuntu openssh-server packages and is ignored; remove it", k.name))
		return 0, false
	case alias:
		i := rep(kw, Warning, CodeAlias, "%s is an old name for %s; use %s instead", k.name, k.target, k.target)
		l.addFix(i, Fix{
			Title: "Rename to " + k.target,
			Edits: []Edit{{File: file, Range: kw, NewText: k.target}},
			Safe:  true,
		})
	}
	c := canonical(k)

	if c.name == "Match" {
		l.matchCriteria(file, d, args)
		l.matches++
		l.occurrence(at, l.matches, c.name)
		return l.matches, true
	}
	l.occurrence(at, ctx, c.name)

	if c.check != nil {
		if err := c.check(dist, args); err != nil {
			var ce *checkError
			if !errors.As(err, &ce) {
				ce = &checkError{msg: err.Error(), arg: -1, name: -1}
			}
			sev := Error
			if ce.warn {
				sev = Warning
			}
			i := rep(checkRange(d, ce), sev, CodeInvalidValue, "%s: %v", d.Keyword.Text, err)
			if ce.unsupported && c.algos != nil {
				l.unsupportedFix(i, file, d, c.algos(dist))
			}
			if !ce.warn {
				return 0, false
			}
		}
	}

	switch c.name {
	case "Include":
		l.include(file, d, ctx, depth)
		return 0, false
	case "Subsystem":
		key := Context{ctx, args[0]}
		if prev, ok := l.subsystems[key]; ok {
			// Older sshd refuses a second definition; newer sshd keeps the first.
			var i int
			if dist.version < subsystemDuplicateOK {
				i = rep(d.Args[0].Span, Error, CodeDuplicateSubsystem, "Subsystem %q is already defined at %s", args[0], prev)
			} else {
				i = rep(d.Args[0].Span, Warning, CodeDuplicateSubsystem, "Subsystem %q is already defined at %s; sshd uses the first definition", args[0], prev)
			}
			l.a.Findings[i].Related = []Location{prev}
		} else {
			l.subsystems[key] = at
		}
		return 0, false
	case "HostKey":
		l.hostKeyPractice(file, d)
	}

	if c.repeatable {
		return 0, false
	}
	key := Context{ctx, c.name}
	if prev, ok := l.a.Effective[key]; ok {
		i := rep(kw, Warning, CodeDuplicate, "%s is already set at %s; sshd uses the first value", c.name, prev)
		l.a.Findings[i].Related = []Location{prev}
		l.duplicates = append(l.duplicates, duplicate{i, f, d})
		return 0, false
	}
	l.a.Effective[key] = at
	l.bestPractice(file, d, c.name, args)
	return 0, false
}

func (l *linter) occurrence(at Location, ctx int, keyword string) {
	l.a.Occurrences[keyword] = append(l.a.Occurrences[keyword], Occurrence{at, Context{ctx, keyword}})
}

// duplicateFixes offers to delete a duplicate line only when it was walked
// once and its earlier definition is on another line, so the deletion can't
// remove the value sshd uses in another walk.
func (l *linter) duplicateFixes() {
	for _, dup := range l.duplicates {
		fd := &l.a.Findings[dup.finding]
		at := Location{fd.File, dup.d.Keyword.Span}
		if !l.a.Reached(at) || l.a.SameLine(at, fd.Related[0]) {
			continue
		}
		fd.Fixes = append(fd.Fixes, Fix{
			Title: "Remove duplicate " + dup.d.Keyword.Text,
			Edits: []Edit{deleteLine(fd.File, dup.file, dup.d)},
		})
	}
}

// matchCriteria validates a Match line's criteria. "all" must appear alone,
// "invalid-user" takes no value, and every other criterion takes one, given
// as the next argument or as criterion=value.
func (l *linter) matchCriteria(file string, d *ast.Directive, args []string) {
	allowed := setOf(l.d.matchCriteria)
	rep := func(i int, format string, a ...any) {
		l.report(file, d.Num, d.Args[i].Span, Error, CodeBadMatch, format, a...)
	}
	for i := 0; i < len(args); i++ {
		crit := strings.ToLower(args[i])
		hasValue := false
		if name, _, ok := strings.Cut(crit, "="); ok && allowed[name] {
			crit, hasValue = name, true
		}
		if !allowed[crit] {
			rep(i, "Match: unsupported criterion %q on %s; expected one of %s",
				args[i], l.d.Name, strings.Join(l.d.matchCriteria, ", "))
			return
		}
		switch {
		case crit == "all":
			if len(args) > 1 {
				rep(i, `Match: "all" cannot be combined with other criteria`)
			}
			return
		case crit == "invalid-user", hasValue:
			continue
		}
		if i+1 >= len(args) {
			rep(i, "Match: missing value for %q", args[i])
			return
		}
		i++
	}
}

func (l *linter) include(file string, d *ast.Directive, ctx, depth int) {
	if depth+1 > maxIncludeDepth {
		l.report(file, d.Num, d.Keyword.Span, Error, CodeInclude, "Include nested too deeply")
		return
	}
	cycleReported := false
	for _, a := range d.Args {
		if l.limitHit || l.done() {
			return
		}
		rep := func(sev Severity, code, format string, args ...any) {
			l.report(file, d.Num, a.Span, sev, code, format, args...)
		}
		inc := Include{At: Location{file, a.Span}, Pattern: a.Value}
		pattern := a.Value
		if !filepath.IsAbs(pattern) {
			if l.opts.NoRelativeIncludes {
				rep(Warning, CodeInclude, "Include: relative path with no base directory (unsaved document, no workspace); not followed")
				l.a.Includes = append(l.a.Includes, inc)
				continue
			}
			pattern = filepath.Join(l.baseDir, pattern)
		} else if l.opts.Root != "" {
			pattern = filepath.Join(l.opts.Root, pattern)
		}
		paths, err := filepath.Glob(pattern)
		if err != nil {
			rep(Error, CodeInclude, "Include: bad pattern %q: %v", pattern, err)
			l.a.Includes = append(l.a.Includes, inc)
			continue
		}
		inc.Paths = paths
		l.a.Includes = append(l.a.Includes, inc)
		for _, p := range paths {
			if l.done() {
				return
			}
			if l.globs >= maxIncludeMatches {
				if !l.limitHit {
					rep(Error, CodeInclude, "Include: more than %d include matches; not following further includes", maxIncludeMatches)
					l.limitHit = true
				}
				return
			}
			l.globs++
			canon := l.canon(p)
			info, err := os.Stat(p)
			if err != nil {
				if l.opts.Root != "" {
					rep(Warning, CodeInclude, "Include: %v (may be valid on the target host)", err)
				} else {
					rep(Error, CodeInclude, "Include: %v", err)
				}
				continue
			}
			if info.IsDir() {
				continue
			}
			if !info.Mode().IsRegular() {
				rep(Warning, CodeInclude, "%s is not a regular file; not read", p)
				continue
			}
			if slices.Contains(l.stack, canon) {
				if !cycleReported {
					rep(Error, CodeIncludeCycle, "Include nested too deeply")
					cycleReported = true
				}
				continue
			}
			src := l.load(p, canon)
			if src.file == nil {
				rep(src.sev, CodeInclude, "%s", src.msg)
				continue
			}
			l.a.Files[p] = src.file
			l.stack = append(l.stack, canon)
			l.config(p, src.file, ctx, depth+1)
			l.stack = l.stack[:len(l.stack)-1]
		}
	}
}

// errNotRegular is returned by openRegular for anything but a regular file.
var errNotRegular = errors.New("not a regular file")

// load reads and parses an included file once per run, preferring the
// overlay.
func (l *linter) load(p, canon string) *source {
	if s, ok := l.cache[canon]; ok {
		return s
	}
	var s *source
	if b, ok := l.opts.Overlay[canon]; ok {
		s = &source{file: ast.Parse(b)}
	} else {
		s = readInclude(p, l.opts.MaxFileBytes)
	}
	l.cache[canon] = s
	return s
}

func readInclude(p string, max int64) *source {
	f, err := openRegular(p)
	if errors.Is(err, errNotRegular) {
		return &source{sev: Warning, msg: fmt.Sprintf("%s is not a regular file; not read", p)}
	}
	if err != nil {
		return &source{sev: Error, msg: fmt.Sprintf("Include: %v", err)}
	}
	defer f.Close()
	var r io.Reader = f
	if max > 0 {
		r = io.LimitReader(f, max+1)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return &source{sev: Error, msg: fmt.Sprintf("Include: %v", err)}
	}
	if max > 0 && int64(len(b)) > max {
		return &source{sev: Error, msg: fmt.Sprintf("Include: %s: larger than %d bytes; not read", p, max)}
	}
	return &source{file: ast.Parse(b)}
}

// distrosWhere lists the IDs of the releases for which ok is true.
func distrosWhere(ok func(*Distro) bool) []string {
	var ids []string
	for _, d := range Distros {
		if ok(d) {
			ids = append(ids, d.ID)
		}
	}
	return ids
}

// --- ranges and edits ---

// argsSpan covers the arguments, without any trailing comment.
func argsSpan(d *ast.Directive) ast.Span {
	return ast.Span{Start: d.Args[0].Span.Start, End: d.Args[len(d.Args)-1].Span.End}
}

func checkRange(d *ast.Directive, e *checkError) ast.Span {
	if e.arg < 0 || e.arg >= len(d.Args) {
		return argsSpan(d)
	}
	a := d.Args[e.arg]
	if e.to > e.arg && e.to < len(d.Args) {
		return ast.Span{Start: a.Span.Start, End: d.Args[e.to].Span.End}
	}
	if e.name >= 0 {
		if spans := NameSpans(a); e.name < len(spans) {
			return spans[e.name]
		}
	}
	return a.Span
}

// NameSpans returns the span of each name in a comma-separated algorithm
// list, after any "+", "-" or "^" prefix, or nil when the argument is quoted
// or escaped.
func NameSpans(a *ast.Arg) []ast.Span {
	if a.Raw != a.Value {
		return nil
	}
	at := func(i int) ast.Pos {
		return ast.Pos{Offset: a.Span.Start.Offset + i, Line: a.Span.Start.Line, Col: a.Span.Start.Col + i}
	}
	start := len(a.Raw) - len(strings.TrimLeft(a.Raw, "+-^"))
	var spans []ast.Span
	for i := start; i <= len(a.Raw); i++ {
		if i == len(a.Raw) || a.Raw[i] == ',' {
			spans = append(spans, ast.Span{Start: at(start), End: at(i)})
			start = i + 1
		}
	}
	return spans
}

// deleteLine removes d's line and one line terminator.
func deleteLine(file string, f *ast.File, d *ast.Directive) Edit {
	s := d.Span
	switch {
	case s.End.Offset < len(f.Src):
		s.End = ast.Pos{Offset: s.End.Offset + 1, Line: d.Num + 1}
	case d.Num > 1:
		s.Start = f.Lines[d.Num-2].Info().Span.End
	}
	return Edit{File: file, Range: s}
}

// QuoteArg serializes an argument value, quoting it when sshd would
// otherwise split or misread it.
func QuoteArg(v string) string {
	if v != "" && !strings.ContainsAny(v, " \t\r\n\"'\\#") {
		return v
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(v) + `"`
}

func replaceArg(file string, a *ast.Arg, v string) Edit {
	return Edit{File: file, Range: a.Span, NewText: QuoteArg(v)}
}

// unsupportedFix removes every name the release doesn't support from the
// algorithm list, unless that would leave it empty.
func (l *linter) unsupportedFix(i int, file string, d *ast.Directive, supported []string) {
	v := d.Args[0].Value
	prefix := v[:len(v)-len(strings.TrimLeft(v, "+-^"))]
	var keep []string
	for _, name := range algoNames(v) {
		if name != "" && algoKnown(name, supported) {
			keep = append(keep, name)
		}
	}
	if len(keep) == 0 {
		return
	}
	l.addFix(i, Fix{
		Title: "Remove algorithms not supported on " + l.d.Name,
		Edits: []Edit{replaceArg(file, d.Args[0], prefix+strings.Join(keep, ","))},
	})
}

// --- best practices ---

func (l *linter) bestPractice(file string, d *ast.Directive, keyword string, args []string) {
	rep := func(rng ast.Span, format string, a ...any) int {
		return l.report(file, d.Num, rng, Warning, CodeBestPractice, format, a...)
	}
	for _, r := range exactRules {
		if r.keyword == keyword {
			got := strings.Join(args, " ")
			if !strings.EqualFold(got, r.want) {
				i := rep(argsSpan(d), "best practice: %s should be %q, got %q", keyword, r.want, got)
				l.addFix(i, Fix{
					Title: fmt.Sprintf("Set %s to %s", keyword, r.want),
					Edits: []Edit{{File: file, Range: argsSpan(d), NewText: r.want}},
				})
			}
			return
		}
	}

	if keyword == "RequiredRSASize" && l.d.best.requiredRSASize > 0 {
		if n, err := strconv.Atoi(args[0]); err == nil && n < l.d.best.requiredRSASize {
			want := strconv.Itoa(l.d.best.requiredRSASize)
			i := rep(d.Args[0].Span, "best practice: RequiredRSASize should be at least %d, got %d", l.d.best.requiredRSASize, n)
			l.addFix(i, Fix{Title: "Set RequiredRSASize to " + want, Edits: []Edit{replaceArg(file, d.Args[0], want)}})
		}
		return
	}

	recommended := l.d.best.algoList(keyword)
	if recommended == nil || strings.HasPrefix(args[0], "-") {
		return
	}
	rec := setOf(recommended)
	names := algoNames(args[0])
	var bad []string
	isBad := map[int]bool{}
	for i, name := range names {
		if strings.ContainsAny(name, "*?") {
			// A wildcard is fine only if everything it selects is recommended.
			for _, s := range algorithmsFor(l.d, keyword) {
				if ok, _ := filepath.Match(name, s); ok && !rec[s] {
					bad, isBad[i] = append(bad, name), true
					break
				}
			}
			continue
		}
		if !rec[name] {
			bad, isBad[i] = append(bad, name), true
		}
	}
	if len(bad) == 0 {
		return
	}
	rng := d.Args[0].Span
	if spans := NameSpans(d.Args[0]); len(bad) == 1 && spans != nil {
		for j := range names {
			if isBad[j] {
				rng = spans[j]
			}
		}
	}
	i := rep(rng, "best practice: %s should only use %s; not recommended: %s",
		keyword, strings.Join(recommended, ","), strings.Join(bad, ","))

	v := args[0]
	prefix := v[:len(v)-len(strings.TrimLeft(v, "+-^"))]
	var keep []string
	for j, name := range names {
		if !isBad[j] && name != "" {
			keep = append(keep, name)
		}
	}
	if len(keep) == 0 {
		l.addFix(i, Fix{
			Title: "Replace with the recommended list",
			Edits: []Edit{replaceArg(file, d.Args[0], strings.Join(recommended, ","))},
		})
		return
	}
	l.addFix(i, Fix{
		Title: "Remove algorithms that are not recommended",
		Edits: []Edit{replaceArg(file, d.Args[0], prefix+strings.Join(keep, ","))},
	})
}

// algorithmsFor is the set a wildcard in keyword's value is matched against.
func algorithmsFor(d *Distro, keyword string) []string {
	switch keyword {
	case "KexAlgorithms":
		return concat(d.kex, gssKex)
	case "Ciphers":
		return ciphers
	case "MACs":
		return macs
	case "CASignatureAlgorithms":
		return d.caSig
	case "GSSAPIKexAlgorithms":
		return gssKex
	}
	return d.keySig
}

func (l *linter) hostKeyPractice(file string, d *ast.Directive) {
	path := d.Args[0].Value
	for _, want := range recommendedHostKeys {
		if path == want {
			return
		}
	}
	l.report(file, d.Num, d.Args[0].Span, Warning, CodeBestPractice,
		"best practice: HostKey should be one of %s, got %q", strings.Join(recommendedHostKeys, ", "), path)
}
