// Package ast parses sshd_config files into a lossless syntax tree: every
// line keeps its raw text, and keywords, separators, arguments and trailing
// comments carry exact byte spans, so tools can report and edit precise
// ranges.
//
// Parsing follows sshd's own rules (process_server_config_line and
// argv_split): lines are split on "\n" only, keywords are separated from their
// arguments by whitespace and/or a single "=", arguments may be quoted or
// escaped, and an unquoted "#" that starts an argument ends the line.
package ast

import (
	"errors"
	"sort"
	"strings"
)

// whitespace is the set sshd trims and splits on.
const whitespace = " \t\r\n"

// ErrQuotes is the error for an argument with an unbalanced quote.
var ErrQuotes = errors.New("invalid quotes")

// Pos is a position in the source. Line is 1-based; Col is the 0-based byte
// offset within the line.
type Pos struct {
	Offset int
	Line   int
	Col    int
}

// Span is the half-open byte range [Start, End).
type Span struct {
	Start Pos
	End   Pos
}

// Contains reports whether offset is inside the span, counting the end
// offset too (a cursor right after a token is on it).
func (s Span) Contains(offset int) bool {
	return offset >= s.Start.Offset && offset <= s.End.Offset
}

// Token is a piece of a line with its text and span.
type Token struct {
	Text string
	Span Span
}

// Node is one line of a file: *Blank, *CommentLine or *Directive.
type Node interface {
	Info() *LineInfo
}

// LineInfo is what every line node has.
type LineInfo struct {
	// Raw is the line exactly as written, without its "\n" terminator.
	Raw string
	// Num is the 1-based line number.
	Num int
	// Span covers Raw.
	Span Span
	// Block is the index of the block the line belongs to: 0 for the global
	// section, n for the n-th Match block. A Match line belongs to the block
	// it opens.
	Block int
}

// Info returns the line's common fields.
func (l *LineInfo) Info() *LineInfo { return l }

// Blank is a line with only whitespace.
type Blank struct{ LineInfo }

// CommentLine is a line whose first non-whitespace character is "#".
type CommentLine struct {
	LineInfo
	Comment Comment
}

// Comment is comment text starting at its "#".
type Comment struct {
	Text string
	Span Span
}

// Arg is one argument of a directive.
type Arg struct {
	// Value is the argument with quotes and escapes removed.
	Value string
	// Raw is the argument as written.
	Raw  string
	Span Span
	// Quote is the first quote character used in the argument, or 0.
	Quote byte
}

// Error is a parse error with the span it applies to.
type Error struct {
	Err  error
	Span Span
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// Directive is a keyword line.
type Directive struct {
	LineInfo
	Keyword Token
	// Sep is the "=" between keyword and arguments, when present.
	Sep *Token
	// Value is the argument text as written with trailing whitespace removed.
	// Like sshdconfig's Line.Value it includes any trailing comment.
	Value Token
	// Args are the arguments, split the way sshd splits them. When Err is set
	// they are the arguments before the one that failed.
	Args []*Arg
	// Comment is the unquoted "#" comment that ends the arguments, a
	// sub-span of Value.
	Comment *Comment
	Err     *Error
}

// Is reports whether the directive's keyword is key, ignoring case as sshd
// does.
func (d *Directive) Is(key string) bool {
	return strings.EqualFold(d.Keyword.Text, key)
}

// ArgValues returns the unquoted argument values.
func (d *Directive) ArgValues() []string {
	if len(d.Args) == 0 {
		return nil
	}
	values := make([]string, len(d.Args))
	for i, a := range d.Args {
		values[i] = a.Value
	}
	return values
}

// Block is the global section (Index 0, Match nil) or a Match block.
type Block struct {
	Index int
	Match *Directive
	Lines []Node
	// Span runs from the start of the first line to the end of the last; it
	// is zero for an empty block.
	Span Span
}

// File is a parsed sshd_config file.
type File struct {
	Src   []byte
	Lines []Node
	// Blocks always starts with the global section, which may be empty.
	Blocks          []*Block
	TrailingNewline bool
}

// Parse parses the contents of an sshd_config file. Concatenating every
// line's Raw with "\n" between them, plus a final "\n" when TrailingNewline
// is set, gives back src.
func Parse(src []byte) *File {
	f := &File{Src: src, Blocks: []*Block{{Index: 0}}}
	text := string(src)
	if text == "" {
		return f
	}
	if strings.HasSuffix(text, "\n") {
		f.TrailingNewline = true
		text = text[:len(text)-1]
	}
	offset := 0
	for i, raw := range strings.Split(text, "\n") {
		f.Lines = append(f.Lines, parseLine(raw, offset, i+1))
		offset += len(raw) + 1
	}
	for _, n := range f.Lines {
		info := n.Info()
		if d, ok := n.(*Directive); ok && d.Is("Match") {
			f.Blocks = append(f.Blocks, &Block{Index: len(f.Blocks), Match: d})
		}
		b := f.Blocks[len(f.Blocks)-1]
		info.Block = b.Index
		if len(b.Lines) == 0 {
			b.Span.Start = info.Span.Start
		}
		b.Span.End = info.Span.End
		b.Lines = append(b.Lines, n)
	}
	return f
}

// ParseLine parses raw as a single line, even if it contains "\n" (sshd
// treats "\n" inside a value as whitespace). It returns nil for blank and
// comment lines. Positions are relative to raw, on line 1.
func ParseLine(raw string) *Directive {
	d, _ := parseLine(raw, 0, 1).(*Directive)
	return d
}

// SplitArgs splits an argument string the way sshd's argv_split does with
// comment termination enabled. On unbalanced quotes it returns the arguments
// before the failing one and ErrQuotes.
func SplitArgs(s string) ([]string, error) {
	args, _, errAt := scanArgs(s)
	var values []string
	for _, a := range args {
		values = append(values, a.value)
	}
	if errAt >= 0 {
		return values, ErrQuotes
	}
	return values, nil
}

// Inspect calls fn for each line of f in order, stopping early when fn
// returns false.
func Inspect(f *File, fn func(Node) bool) {
	for _, n := range f.Lines {
		if !fn(n) {
			return
		}
	}
}

// PartKind says which part of a line a position is on.
type PartKind int

const (
	// PartNone is whitespace, a blank line or nothing.
	PartNone PartKind = iota
	PartKeyword
	PartSep
	PartArg
	PartComment
)

// Part is the part of a line at a position. Arg is the argument index when
// Kind is PartArg.
type Part struct {
	Kind PartKind
	Arg  int
}

// At returns the line holding offset and the part of it at offset. A token
// that starts at offset wins over one that ends there. It returns nil when
// offset is outside every line.
func (f *File) At(offset int) (Node, Part) {
	i := sort.Search(len(f.Lines), func(i int) bool {
		return f.Lines[i].Info().Span.End.Offset >= offset
	})
	if i == len(f.Lines) || f.Lines[i].Info().Span.Start.Offset > offset {
		return nil, Part{}
	}
	n := f.Lines[i]
	switch n := n.(type) {
	case *CommentLine:
		return n, Part{Kind: PartComment}
	case *Directive:
		return n, directivePart(n, offset)
	}
	return n, Part{}
}

func directivePart(d *Directive, offset int) Part {
	type candidate struct {
		span Span
		part Part
	}
	cands := []candidate{{d.Keyword.Span, Part{Kind: PartKeyword}}}
	if d.Sep != nil {
		cands = append(cands, candidate{d.Sep.Span, Part{Kind: PartSep}})
	}
	for i, a := range d.Args {
		cands = append(cands, candidate{a.Span, Part{Kind: PartArg, Arg: i}})
	}
	if d.Comment != nil {
		cands = append(cands, candidate{d.Comment.Span, Part{Kind: PartComment}})
	}
	for _, c := range cands {
		if offset >= c.span.Start.Offset && offset < c.span.End.Offset {
			return c.part
		}
	}
	for _, c := range cands {
		if offset == c.span.End.Offset {
			return c.part
		}
	}
	return Part{}
}

func isSpace(c byte) bool { return strings.IndexByte(whitespace, c) >= 0 }

// parseLine parses one line that starts at byte offset start in the file.
func parseLine(raw string, start, num int) Node {
	pos := func(col int) Pos { return Pos{Offset: start + col, Line: num, Col: col} }
	span := func(from, to int) Span { return Span{pos(from), pos(to)} }
	tok := func(from, to int) Token { return Token{Text: raw[from:to], Span: span(from, to)} }

	info := LineInfo{Raw: raw, Num: num, Span: span(0, len(raw))}
	right := len(strings.TrimRight(raw, whitespace+"\f"))
	left := right - len(strings.TrimLeft(raw[:right], whitespace))
	if left == right {
		return &Blank{info}
	}
	if raw[left] == '#' {
		return &CommentLine{LineInfo: info, Comment: Comment{Text: raw[left:right], Span: span(left, right)}}
	}

	d := &Directive{LineInfo: info}
	rel := strings.IndexAny(raw[left:right], whitespace+"=")
	if rel == -1 {
		d.Keyword = tok(left, right)
		d.Value = tok(right, right)
		return d
	}
	i := left + rel
	d.Keyword = tok(left, i)
	for i < right && isSpace(raw[i]) {
		i++
	}
	if i < right && raw[i] == '=' {
		sep := tok(i, i+1)
		d.Sep = &sep
		i++
		for i < right && isSpace(raw[i]) {
			i++
		}
	}
	d.Value = tok(i, right)

	args, commentAt, errAt := scanArgs(raw[i:right])
	for _, a := range args {
		d.Args = append(d.Args, &Arg{
			Value: a.value,
			Raw:   raw[i+a.start : i+a.end],
			Span:  span(i+a.start, i+a.end),
			Quote: a.quote,
		})
	}
	if commentAt >= 0 {
		d.Comment = &Comment{Text: raw[i+commentAt : right], Span: span(i+commentAt, right)}
	}
	if errAt >= 0 {
		d.Err = &Error{Err: ErrQuotes, Span: span(i+errAt, right)}
	}
	return d
}

type scannedArg struct {
	value      string
	start, end int
	quote      byte
}

// scanArgs is sshd's argv_split with comment termination, recording where
// each argument is. commentAt is the index of the "#" that ended the
// arguments, and errAt the index of the opening quote that was never closed;
// each is -1 when absent.
func scanArgs(s string) (args []scannedArg, commentAt, errAt int) {
	commentAt, errAt = -1, -1
	i := 0
	for i < len(s) {
		for i < len(s) && isSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '#' {
			commentAt = i
			break
		}
		start := i
		var b strings.Builder
		var quote, firstQuote byte
		quoteAt := -1
		for ; i < len(s); i++ {
			ch := s[i]
			if quote == 0 && isSpace(ch) {
				break
			}
			if ch == '\\' && i+1 < len(s) {
				next := s[i+1]
				if next == '\'' || next == '"' || next == '\\' || (quote == 0 && next == ' ') {
					b.WriteByte(next)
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
				quoteAt = i
				if firstQuote == 0 {
					firstQuote = ch
				}
				continue
			}
			b.WriteByte(ch)
		}
		if quote != 0 {
			errAt = quoteAt
			return args, commentAt, errAt
		}
		args = append(args, scannedArg{value: b.String(), start: start, end: i, quote: firstQuote})
	}
	return args, commentAt, errAt
}
