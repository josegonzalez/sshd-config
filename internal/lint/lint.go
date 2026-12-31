// Package lint checks an sshd_config file against what a given Debian or
// Ubuntu release's sshd accepts, and against hardening best practices for
// that release.
package lint

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"sshd-config/internal/sshdconfig"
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

// Finding is one problem found in a config file.
type Finding struct {
	File     string
	Line     int
	Severity Severity
	Message  string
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
}

const (
	// maxIncludeDepth matches sshd's SERVCONF_MAX_DEPTH.
	maxIncludeDepth = 16
	// subsystemDuplicateOK is the oldest supported OpenSSH version that
	// ignores a repeated Subsystem name instead of refusing to start.
	subsystemDuplicateOK = 906
)

type location struct {
	file string
	line int
}

func (l location) String() string { return fmt.Sprintf("%s:%d", l.file, l.line) }

type ctxKey struct {
	ctx     int
	keyword string
}

type linter struct {
	d        *Distro
	baseDir  string
	root     string
	findings []Finding
	// first records where each non-repeatable keyword was first set in each
	// context (0 = global, n = the nth Match block).
	first      map[ctxKey]location
	subsystems map[ctxKey]location
	matches    int
}

// File lints the sshd_config file at path and any files it includes.
func File(path string, opts Options) ([]Finding, error) {
	cfg, err := sshdconfig.ReadFile(path)
	if err != nil {
		return nil, err
	}
	l := &linter{
		d:          opts.Distro,
		baseDir:    opts.BaseDir,
		root:       opts.Root,
		first:      map[ctxKey]location{},
		subsystems: map[ctxKey]location{},
	}
	if l.d == nil {
		l.d = Any
	}
	if l.baseDir == "" {
		l.baseDir = filepath.Dir(path)
	}
	l.config(path, cfg, 0, 0)
	return l.findings, nil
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

func (l *linter) report(at location, sev Severity, format string, args ...any) {
	l.findings = append(l.findings, Finding{File: at.file, Line: at.line, Severity: sev, Message: fmt.Sprintf(format, args...)})
}

// config lints one file. ctx is the Match context the file was included from;
// a Match block opened inside the file ends with the file, as in sshd.
func (l *linter) config(file string, cfg *sshdconfig.Config, ctx, depth int) {
	for _, line := range cfg.Lines {
		if !line.IsDirective() {
			continue
		}
		at := location{file, line.Num}
		if next, ok := l.directive(at, line, ctx, depth); ok {
			ctx = next
		}
	}
}

// directive lints one directive. When it opens a Match block it returns the
// new context and true.
func (l *linter) directive(at location, line *sshdconfig.Line, ctx, depth int) (int, bool) {
	d := l.d
	if line.Err != nil {
		l.report(at, Error, "%s: %v", line.Keyword, line.Err)
		return 0, false
	}
	if len(line.Args) == 0 {
		l.report(at, Error, "no argument after keyword %q", line.Keyword)
		return 0, false
	}
	k := lookupKeyword(line.Keyword)
	if k == nil {
		l.report(at, Error, "unknown keyword %q", line.Keyword)
		return 0, false
	}
	if !k.availableOn(d) {
		l.report(at, Error, "%s is not supported on %s (OpenSSH %s); supported on %s",
			k.name, d.Name, d.OpenSSH, strings.Join(distrosWhere(k.availableOn), ", "))
		return 0, false
	}
	if ctx != 0 && !k.allowedInMatch(d) {
		msg := fmt.Sprintf("%s is not allowed inside a Match block", k.name)
		if others := distrosWhere(k.allowedInMatch); len(others) > 0 {
			msg += fmt.Sprintf(" on %s; allowed on %s", d.Name, strings.Join(others, ", "))
		}
		l.report(at, Error, "%s", msg)
		return 0, false
	}

	switch k.status {
	case deprecated:
		l.report(at, Warning, "%s is deprecated and ignored by sshd; remove it", k.name)
		return 0, false
	case ignored:
		l.report(at, Warning, "%s is ignored by sshd; remove it", k.name)
		return 0, false
	case unsupported:
		l.report(at, Warning, "%s is not supported by the Debian and Ubuntu openssh-server packages and is ignored; remove it", k.name)
		return 0, false
	case alias:
		l.report(at, Warning, "%s is an old name for %s; use %s instead", k.name, k.target, k.target)
	}
	c := canonical(k)

	if c.name == "Match" {
		l.matchCriteria(at, line.Args)
		l.matches++
		return l.matches, true
	}

	if c.check != nil {
		if err := c.check(d, line.Args); err != nil {
			var w warning
			if !errors.As(err, &w) {
				l.report(at, Error, "%s: %v", line.Keyword, err)
				return 0, false
			}
			l.report(at, Warning, "%s: %v", line.Keyword, err)
		}
	}

	switch c.name {
	case "Include":
		l.include(at, line.Args, ctx, depth)
		return 0, false
	case "Subsystem":
		key := ctxKey{ctx, line.Args[0]}
		if prev, ok := l.subsystems[key]; ok {
			// Older sshd refuses a second definition; newer sshd keeps the first.
			if d.version < subsystemDuplicateOK {
				l.report(at, Error, "Subsystem %q is already defined at %s", line.Args[0], prev)
			} else {
				l.report(at, Warning, "Subsystem %q is already defined at %s; sshd uses the first definition", line.Args[0], prev)
			}
		} else {
			l.subsystems[key] = at
		}
		return 0, false
	case "HostKey":
		l.hostKeyPractice(at, line.Args[0])
	}

	if c.repeatable {
		return 0, false
	}
	key := ctxKey{ctx, c.name}
	if prev, ok := l.first[key]; ok {
		l.report(at, Warning, "%s is already set at %s; sshd uses the first value", c.name, prev)
		return 0, false
	}
	l.first[key] = at
	l.bestPractice(at, c.name, line.Args)
	return 0, false
}

// matchCriteria validates a Match line's criteria. "all" must appear alone,
// "invalid-user" takes no value, and every other criterion takes one, given
// as the next argument or as criterion=value.
func (l *linter) matchCriteria(at location, args []string) {
	allowed := setOf(l.d.matchCriteria)
	for i := 0; i < len(args); i++ {
		crit := strings.ToLower(args[i])
		hasValue := false
		if name, _, ok := strings.Cut(crit, "="); ok && allowed[name] {
			crit, hasValue = name, true
		}
		if !allowed[crit] {
			l.report(at, Error, "Match: unsupported criterion %q on %s; expected one of %s",
				args[i], l.d.Name, strings.Join(l.d.matchCriteria, ", "))
			return
		}
		switch {
		case crit == "all":
			if len(args) > 1 {
				l.report(at, Error, `Match: "all" cannot be combined with other criteria`)
			}
			return
		case crit == "invalid-user", hasValue:
			continue
		}
		if i+1 >= len(args) {
			l.report(at, Error, "Match: missing value for %q", args[i])
			return
		}
		i++
	}
}

func (l *linter) include(at location, patterns []string, ctx, depth int) {
	if depth+1 > maxIncludeDepth {
		l.report(at, Error, "Include nested too deeply")
		return
	}
	for _, pattern := range patterns {
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(l.baseDir, pattern)
		} else if l.root != "" {
			pattern = filepath.Join(l.root, pattern)
		}
		paths, err := filepath.Glob(pattern)
		if err != nil {
			l.report(at, Error, "Include: bad pattern %q: %v", pattern, err)
			continue
		}
		for _, p := range paths {
			info, err := os.Stat(p)
			if err != nil || info.IsDir() {
				continue
			}
			cfg, err := sshdconfig.ReadFile(p)
			if err != nil {
				l.report(at, Error, "Include: %v", err)
				continue
			}
			l.config(p, cfg, ctx, depth+1)
		}
	}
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

// --- best practices ---

func (l *linter) bestPractice(at location, keyword string, args []string) {
	for _, r := range exactRules {
		if r.keyword == keyword {
			got := strings.Join(args, " ")
			if !strings.EqualFold(got, r.want) {
				l.report(at, Warning, "best practice: %s should be %q, got %q", keyword, r.want, got)
			}
			return
		}
	}

	if keyword == "RequiredRSASize" && l.d.best.requiredRSASize > 0 {
		if n, err := strconv.Atoi(args[0]); err == nil && n < l.d.best.requiredRSASize {
			l.report(at, Warning, "best practice: RequiredRSASize should be at least %d, got %d", l.d.best.requiredRSASize, n)
		}
		return
	}

	recommended := l.d.best.algoList(keyword)
	if recommended == nil || strings.HasPrefix(args[0], "-") {
		return
	}
	rec := setOf(recommended)
	var bad []string
	for _, name := range algoNames(args[0]) {
		if strings.ContainsAny(name, "*?") {
			// A wildcard is fine only if everything it selects is recommended.
			for _, s := range l.algorithmsFor(keyword) {
				if ok, _ := filepath.Match(name, s); ok && !rec[s] {
					bad = append(bad, name)
					break
				}
			}
			continue
		}
		if !rec[name] {
			bad = append(bad, name)
		}
	}
	if len(bad) > 0 {
		l.report(at, Warning, "best practice: %s should only use %s; not recommended: %s",
			keyword, strings.Join(recommended, ","), strings.Join(bad, ","))
	}
}

// algorithmsFor is the set a wildcard in keyword's value is matched against.
func (l *linter) algorithmsFor(keyword string) []string {
	switch keyword {
	case "KexAlgorithms":
		return concat(l.d.kex, gssKex)
	case "Ciphers":
		return ciphers
	case "MACs":
		return macs
	case "CASignatureAlgorithms":
		return l.d.caSig
	case "GSSAPIKexAlgorithms":
		return gssKex
	}
	return l.d.keySig
}

func (l *linter) hostKeyPractice(at location, file string) {
	for _, want := range recommendedHostKeys {
		if file == want {
			return
		}
	}
	l.report(at, Warning, "best practice: HostKey should be one of %s, got %q", strings.Join(recommendedHostKeys, ", "), file)
}
