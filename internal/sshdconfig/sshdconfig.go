// Package sshdconfig reads and edits sshd_config files without losing their
// layout: comments, blank lines, ordering, indentation and Match blocks are
// kept exactly as written, and only the lines being changed are rewritten.
//
// Parsing follows sshd's own rules: keywords are case-insensitive, a keyword
// may be separated from its arguments by whitespace and/or a single "=", and
// arguments may be quoted.
package sshdconfig

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const whitespace = " \t\r\n"

// Line is one physical line of an sshd_config file.
type Line struct {
	// Raw is the line exactly as written, without its line terminator.
	Raw string
	// Num is the 1-based line number in the file the line was read from.
	// Lines added by Set or Add have Num 0.
	Num int
	// Keyword is the keyword as written. It is empty for blank and comment lines.
	Keyword string
	// Value is the argument text after the keyword and separator, as written,
	// with trailing whitespace removed.
	Value string
	// Args are the arguments split the way sshd splits them: on whitespace,
	// honouring quotes and backslash escapes, stopping at an unquoted "#" that
	// starts an argument.
	Args []string
	// Err is set when the arguments could not be split (unbalanced quotes).
	Err error
	// Match is the 1-based index of the Match block the line belongs to, or 0
	// when the line is in the global section. A Match line belongs to the block
	// it opens.
	Match int
}

// IsDirective reports whether the line holds a keyword (as opposed to being
// blank or a comment).
func (l *Line) IsDirective() bool {
	return l.Keyword != ""
}

// Is reports whether the line's keyword is key, ignoring case as sshd does.
func (l *Line) Is(key string) bool {
	return l.Keyword != "" && strings.EqualFold(l.Keyword, key)
}

// Config is a parsed sshd_config file.
type Config struct {
	Lines           []*Line
	trailingNewline bool
}

// Parse parses the contents of an sshd_config file.
func Parse(data []byte) *Config {
	c := &Config{}
	text := string(data)
	if text == "" {
		return c
	}
	if strings.HasSuffix(text, "\n") {
		c.trailingNewline = true
		text = strings.TrimSuffix(text, "\n")
	}
	for i, raw := range strings.Split(text, "\n") {
		l := parseLine(raw)
		l.Num = i + 1
		c.Lines = append(c.Lines, l)
	}
	c.renumberMatches()
	return c
}

// ReadFile reads and parses the sshd_config file at path.
func ReadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data), nil
}

// Bytes returns the file contents, with unchanged lines byte-for-byte as read.
func (c *Config) Bytes() []byte {
	var b bytes.Buffer
	for i, l := range c.Lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(l.Raw)
	}
	if c.trailingNewline || (len(c.Lines) > 0 && !c.hadContent()) {
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// hadContent reports whether the config was parsed from non-empty input; a
// config built up from nothing gets a trailing newline.
func (c *Config) hadContent() bool {
	for _, l := range c.Lines {
		if l.Num != 0 {
			return true
		}
	}
	return false
}

// Get returns the values of every global (non-Match) occurrence of key, in
// file order. sshd uses the first one for most keywords.
func (c *Config) Get(key string) []string {
	var values []string
	for _, l := range c.Lines {
		if l.Match == 0 && l.Is(key) {
			values = append(values, l.Value)
		}
	}
	return values
}

// Set makes value the only global value of key. The first global occurrence
// is rewritten in place and any later global occurrences are removed; if the
// key is not set globally, a new line is added at the end of the global
// section. Match blocks are left untouched.
func (c *Config) Set(key, value string) {
	first := -1
	kept := c.Lines[:0:0]
	for i, l := range c.Lines {
		if l.Match == 0 && l.Is(key) {
			if first == -1 {
				first = i
				kept = append(kept, rewriteValue(l, value))
			}
			continue
		}
		kept = append(kept, l)
	}
	c.Lines = kept
	if first == -1 {
		c.insertGlobal(c.globalInsertIndex(), newLine(key, value))
	}
	c.renumberMatches()
}

// Add adds a global value for key after its last global occurrence, or at the
// end of the global section when the key is not set globally.
func (c *Config) Add(key, value string) {
	last := -1
	for i, l := range c.Lines {
		if l.Match == 0 && l.Is(key) {
			last = i
		}
	}
	at := c.globalInsertIndex()
	if last != -1 {
		at = last + 1
	}
	c.insertGlobal(at, newLine(key, value))
	c.renumberMatches()
}

// Unset removes every global occurrence of key and returns how many lines
// were removed. Match blocks are left untouched.
func (c *Config) Unset(key string) int {
	removed := 0
	kept := c.Lines[:0:0]
	for _, l := range c.Lines {
		if l.Match == 0 && l.Is(key) {
			removed++
			continue
		}
		kept = append(kept, l)
	}
	c.Lines = kept
	c.renumberMatches()
	return removed
}

// globalInsertIndex is where a new global line goes: just before the first
// Match block, above any comment lines directly attached to that Match line,
// or at the end of the file when there is no Match block.
func (c *Config) globalInsertIndex() int {
	for i, l := range c.Lines {
		if l.Match != 0 {
			for i > 0 && isComment(c.Lines[i-1]) {
				i--
			}
			return i
		}
	}
	return len(c.Lines)
}

func (c *Config) insertGlobal(at int, l *Line) {
	c.Lines = append(c.Lines, nil)
	copy(c.Lines[at+1:], c.Lines[at:])
	c.Lines[at] = l
}

func (c *Config) renumberMatches() {
	block := 0
	for _, l := range c.Lines {
		if l.Is("Match") {
			block++
		}
		l.Match = block
	}
}

func isComment(l *Line) bool {
	return strings.HasPrefix(strings.TrimLeft(l.Raw, whitespace), "#")
}

func newLine(key, value string) *Line {
	return parseLine(key + " " + value)
}

// rewriteValue replaces the value of l, keeping its indentation and the
// keyword as it was written.
func rewriteValue(l *Line, value string) *Line {
	indent := l.Raw[:len(l.Raw)-len(strings.TrimLeft(l.Raw, " \t"))]
	nl := parseLine(indent + l.Keyword + " " + value)
	nl.Num = l.Num
	return nl
}

// parseLine splits a line into keyword and arguments the way sshd's
// process_server_config_line does.
func parseLine(raw string) *Line {
	l := &Line{Raw: raw}
	s := strings.TrimRight(raw, whitespace+"\f")
	s = strings.TrimLeft(s, whitespace)
	if s == "" || strings.HasPrefix(s, "#") {
		return l
	}
	end := strings.IndexAny(s, whitespace+"=")
	if end == -1 {
		l.Keyword = s
		return l
	}
	l.Keyword = s[:end]
	rest := strings.TrimLeft(s[end:], whitespace)
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], whitespace)
	}
	l.Value = rest
	l.Args, l.Err = SplitArgs(rest)
	return l
}

// ErrQuotes is returned by SplitArgs for unbalanced quotes.
var ErrQuotes = errors.New("invalid quotes")

// SplitArgs splits an argument string the way sshd's argv_split does with
// comment termination enabled.
func SplitArgs(s string) ([]string, error) {
	var args []string
	i := 0
	for i < len(s) {
		for i < len(s) && strings.IndexByte(" \t\r\n", s[i]) >= 0 {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '#' {
			break
		}
		var arg strings.Builder
		var quote byte
		for ; i < len(s); i++ {
			ch := s[i]
			if quote == 0 && strings.IndexByte(" \t\r\n", ch) >= 0 {
				break
			}
			if ch == '\\' && i+1 < len(s) {
				next := s[i+1]
				if next == '\'' || next == '"' || next == '\\' || (quote == 0 && next == ' ') {
					arg.WriteByte(next)
					i++
					continue
				}
			}
			if quote != 0 && ch == quote {
				quote = 0
				continue
			}
			if quote == 0 && (ch == '"' || ch == '\'') {
				quote = ch
				continue
			}
			arg.WriteByte(ch)
		}
		if quote != 0 {
			return args, ErrQuotes
		}
		args = append(args, arg.String())
	}
	return args, nil
}

// WriteFile writes the config to path atomically: the new contents go to a
// temporary file in the same directory, which is synced and then renamed over
// path, so a failure part-way never leaves a truncated sshd_config behind.
// The file's permissions and, where possible, ownership are kept. When path
// is a symlink, its target is replaced.
func (c *Config) WriteFile(path string) error {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	info, err := os.Stat(target)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(target), "."+filepath.Base(target)+".tmp-*")
	if err != nil {
		return err
	}
	cleanup := func(err error) error {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}

	if _, err := tmp.Write(c.Bytes()); err != nil {
		return cleanup(err)
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		return cleanup(err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		// Only root can give a file away; keeping ownership is best-effort.
		_ = tmp.Chown(int(st.Uid), int(st.Gid))
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), target); err != nil {
		os.Remove(tmp.Name())
		return fmt.Errorf("replacing %s: %w", target, err)
	}
	return nil
}
