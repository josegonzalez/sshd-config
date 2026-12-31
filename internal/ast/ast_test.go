package ast

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// raw joins a file's lines back together.
func raw(f *File) []byte {
	var b bytes.Buffer
	for i, n := range f.Lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(n.Info().Raw)
	}
	if f.TrailingNewline {
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// text returns the source text a span covers.
func text(src []byte, s Span) string { return string(src[s.Start.Offset:s.End.Offset]) }

func TestRoundTrip(t *testing.T) {
	inputs := []string{
		"",
		"\n",
		"Port 22",
		"Port 22\r\n#comment\r\n",
		"\n\n  \t\nKey=value\n",
		"Banner \"unterminated\n\fPort 22\f\n",
	}
	for _, in := range inputs {
		if got := string(raw(Parse([]byte(in)))); got != in {
			t.Errorf("round trip changed input:\nin:  %q\nout: %q", in, got)
		}
	}
}

func TestDirectiveSpans(t *testing.T) {
	tests := []struct {
		line    string
		keyword string
		sep     string
		value   string
		args    []string // raw text of each arg
		values  []string // unquoted values
		comment string
		err     string // text the error span covers
	}{
		{line: "Port 22", keyword: "Port", value: "22", args: []string{"22"}, values: []string{"22"}},
		{line: "Port=22", keyword: "Port", sep: "=", value: "22", args: []string{"22"}, values: []string{"22"}},
		{line: "Port = 22", keyword: "Port", sep: "=", value: "22", args: []string{"22"}, values: []string{"22"}},
		{line: "\tport\t22  ", keyword: "port", value: "22", args: []string{"22"}, values: []string{"22"}},
		{line: "Port", keyword: "Port"},
		{line: "Port=", keyword: "Port", sep: "="},
		{line: `Banner "/etc/my banner"`, keyword: "Banner", value: `"/etc/my banner"`, args: []string{`"/etc/my banner"`}, values: []string{"/etc/my banner"}},
		{line: `X a\ b 'c d' "e\"f"`, keyword: "X", value: `a\ b 'c d' "e\"f"`, args: []string{`a\ b`, `'c d'`, `"e\"f"`}, values: []string{"a b", "c d", `e"f`}},
		{line: "AcceptEnv LANG LC_* # trailing", keyword: "AcceptEnv", value: "LANG LC_* # trailing", args: []string{"LANG", "LC_*"}, values: []string{"LANG", "LC_*"}, comment: "# trailing"},
		{line: "X a#b", keyword: "X", value: "a#b", args: []string{"a#b"}, values: []string{"a#b"}},
		{line: `Banner ok "unterminated more`, keyword: "Banner", value: `ok "unterminated more`, args: []string{"ok"}, values: []string{"ok"}, err: `"unterminated more`},
		{line: "Banner==foo", keyword: "Banner", sep: "=", value: "=foo", args: []string{"=foo"}, values: []string{"=foo"}},
		{line: "Port 22\r", keyword: "Port", value: "22", args: []string{"22"}, values: []string{"22"}},
		{line: "Port 22\f", keyword: "Port", value: "22", args: []string{"22"}, values: []string{"22"}},
	}
	for _, tt := range tests {
		f := Parse([]byte(tt.line))
		d, ok := f.Lines[0].(*Directive)
		if !ok {
			t.Errorf("%q: not a directive: %T", tt.line, f.Lines[0])
			continue
		}
		if got := text(f.Src, d.Keyword.Span); got != tt.keyword || d.Keyword.Text != tt.keyword {
			t.Errorf("%q: keyword %q (%q), want %q", tt.line, d.Keyword.Text, got, tt.keyword)
		}
		gotSep := ""
		if d.Sep != nil {
			gotSep = text(f.Src, d.Sep.Span)
		}
		if gotSep != tt.sep {
			t.Errorf("%q: sep %q, want %q", tt.line, gotSep, tt.sep)
		}
		if got := text(f.Src, d.Value.Span); got != tt.value || d.Value.Text != tt.value {
			t.Errorf("%q: value %q (%q), want %q", tt.line, d.Value.Text, got, tt.value)
		}
		var gotArgs []string
		for _, a := range d.Args {
			if text(f.Src, a.Span) != a.Raw {
				t.Errorf("%q: arg span %q != raw %q", tt.line, text(f.Src, a.Span), a.Raw)
			}
			gotArgs = append(gotArgs, a.Raw)
		}
		if !reflect.DeepEqual(gotArgs, tt.args) {
			t.Errorf("%q: args %q, want %q", tt.line, gotArgs, tt.args)
		}
		if got := d.ArgValues(); !reflect.DeepEqual(got, tt.values) {
			t.Errorf("%q: values %q, want %q", tt.line, got, tt.values)
		}
		gotComment := ""
		if d.Comment != nil {
			gotComment = text(f.Src, d.Comment.Span)
			if gotComment != d.Comment.Text {
				t.Errorf("%q: comment span %q != text %q", tt.line, gotComment, d.Comment.Text)
			}
		}
		if gotComment != tt.comment {
			t.Errorf("%q: comment %q, want %q", tt.line, gotComment, tt.comment)
		}
		gotErr := ""
		if d.Err != nil {
			if d.Err.Err != ErrQuotes {
				t.Errorf("%q: err %v, want ErrQuotes", tt.line, d.Err.Err)
			}
			gotErr = text(f.Src, d.Err.Span)
		}
		if gotErr != tt.err {
			t.Errorf("%q: error span %q, want %q", tt.line, gotErr, tt.err)
		}
	}
}

func TestLineKinds(t *testing.T) {
	f := Parse([]byte("  \n  # note\nPort 22\n\f\n"))
	if _, ok := f.Lines[0].(*Blank); !ok {
		t.Errorf("line 1: %T, want *Blank", f.Lines[0])
	}
	c, ok := f.Lines[1].(*CommentLine)
	if !ok || c.Comment.Text != "# note" || text(f.Src, c.Comment.Span) != "# note" {
		t.Errorf("line 2: %#v", f.Lines[1])
	}
	if _, ok := f.Lines[2].(*Directive); !ok {
		t.Errorf("line 3: %T, want *Directive", f.Lines[2])
	}
	if _, ok := f.Lines[3].(*Blank); !ok {
		t.Errorf("line 4 (form feed only): %T, want *Blank", f.Lines[3])
	}
}

func TestPositions(t *testing.T) {
	src := "# héllo\r\nPort 22\nMatch User x\n  Banner none\n"
	f := Parse([]byte(src))
	d := f.Lines[3].(*Directive)
	if d.Keyword.Span.Start != (Pos{Offset: strings.Index(src, "Banner"), Line: 4, Col: 2}) {
		t.Errorf("Banner start %+v", d.Keyword.Span.Start)
	}
	if got := d.Args[0].Span.End; got.Line != 4 || got.Col != 13 {
		t.Errorf("none end %+v", got)
	}
	// The \r stays in line 1's raw text; line 2 starts after the \n.
	if f.Lines[0].Info().Raw != "# héllo\r" || f.Lines[1].Info().Span.Start.Offset != len("# héllo\r\n") {
		t.Errorf("CRLF handling: %q at %d", f.Lines[0].Info().Raw, f.Lines[1].Info().Span.Start.Offset)
	}
}

func TestBlocks(t *testing.T) {
	src := "Port 22\n# c\nmatch User a\n  X y\n\nMatch Group b\nZ 1\n"
	f := Parse([]byte(src))
	if len(f.Blocks) != 3 {
		t.Fatalf("%d blocks, want 3", len(f.Blocks))
	}
	if f.Blocks[0].Match != nil || len(f.Blocks[0].Lines) != 2 {
		t.Errorf("global block: %+v", f.Blocks[0])
	}
	if f.Blocks[1].Match == nil || f.Blocks[1].Match.Keyword.Text != "match" || len(f.Blocks[1].Lines) != 3 {
		t.Errorf("block 1: %+v", f.Blocks[1])
	}
	wantBlock := []int{0, 0, 1, 1, 1, 2, 2}
	for i, n := range f.Lines {
		if n.Info().Block != wantBlock[i] {
			t.Errorf("line %d block %d, want %d", i+1, n.Info().Block, wantBlock[i])
		}
	}
	if got := text(f.Src, f.Blocks[1].Span); got != "match User a\n  X y\n" {
		t.Errorf("block 1 span %q", got)
	}

	empty := Parse([]byte("Match all\n"))
	if len(empty.Blocks) != 2 || len(empty.Blocks[0].Lines) != 0 {
		t.Errorf("leading Match: %+v", empty.Blocks)
	}
}

func TestParseLineKeepsNewlineInValue(t *testing.T) {
	d := ParseLine("Banner a\nb")
	if d == nil || !reflect.DeepEqual(d.ArgValues(), []string{"a", "b"}) || d.Value.Text != "a\nb" {
		t.Fatalf("ParseLine: %#v", d)
	}
	if ParseLine("# c") != nil || ParseLine("  ") != nil {
		t.Error("ParseLine of a comment or blank line should be nil")
	}
}

func TestSplitArgs(t *testing.T) {
	got, err := SplitArgs(`a\ b 'c d' "e\"f"`)
	if err != nil || !reflect.DeepEqual(got, []string{"a b", "c d", `e"f`}) {
		t.Errorf("got %q %v", got, err)
	}
	got, err = SplitArgs(`ok "unterminated`)
	if err != ErrQuotes || !reflect.DeepEqual(got, []string{"ok"}) {
		t.Errorf("got %q %v, want [ok] ErrQuotes", got, err)
	}
}

func TestAt(t *testing.T) {
	src := "Port=22 # c\n\nX a b\n"
	f := Parse([]byte(src))
	tests := []struct {
		offset int
		line   int
		part   Part
	}{
		{0, 1, Part{Kind: PartKeyword}},
		{4, 1, Part{Kind: PartSep}}, // "=" starts here, keyword ends here
		{5, 1, Part{Kind: PartArg}}, // "22"
		{7, 1, Part{Kind: PartArg}}, // right after "22"
		{9, 1, Part{Kind: PartComment}},
		{12, 2, Part{Kind: PartNone}}, // blank line
		{17, 3, Part{Kind: PartArg, Arg: 1}},
	}
	for _, tt := range tests {
		n, part := f.At(tt.offset)
		if n == nil || n.Info().Num != tt.line || part != tt.part {
			t.Errorf("At(%d) = line %v %+v, want line %d %+v", tt.offset, n, part, tt.line, tt.part)
		}
	}
	if n, _ := f.At(len(src) + 5); n != nil {
		t.Errorf("At past end = %v, want nil", n)
	}
}

func TestInspectStops(t *testing.T) {
	f := Parse([]byte("A 1\nB 2\nC 3\n"))
	var seen int
	Inspect(f, func(n Node) bool {
		seen++
		return seen < 2
	})
	if seen != 2 {
		t.Errorf("Inspect visited %d lines, want 2", seen)
	}
}
