package ast_test

import (
	"bytes"
	"reflect"
	"testing"

	"sshd-config/internal/ast"
	"sshd-config/internal/sshdconfig"
)

var seeds = []string{
	"",
	"\n",
	"Port 22\n",
	"Port=22\r\n# c\r\n",
	"Port = 22 # comment\nMatch User a\n  X 'b c' \"d\\\"e\"\n",
	"Banner \"unterminated\n",
	"\fPort 22\f\n\n\t\n",
	"Banner==foo\nKey=\nKey= =x\n",
	`X a\ b \\ \' \" '#x' #y`,
}

func FuzzParse(f *testing.F) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		file := ast.Parse(src)
		var b bytes.Buffer
		for i, n := range file.Lines {
			if i > 0 {
				b.WriteByte('\n')
			}
			info := n.Info()
			if got := string(src[info.Span.Start.Offset:info.Span.End.Offset]); got != info.Raw {
				t.Fatalf("line %d span %q != raw %q", info.Num, got, info.Raw)
			}
			b.WriteString(info.Raw)
			if d, ok := n.(*ast.Directive); ok {
				for _, a := range d.Args {
					if got := string(src[a.Span.Start.Offset:a.Span.End.Offset]); got != a.Raw {
						t.Fatalf("arg span %q != raw %q", got, a.Raw)
					}
				}
			}
		}
		if file.TrailingNewline {
			b.WriteByte('\n')
		}
		if !bytes.Equal(b.Bytes(), src) {
			t.Fatalf("round trip changed input:\nin:  %q\nout: %q", src, b.Bytes())
		}
	})
}

// FuzzParity checks ast against the sshdconfig parser it replaces.
func FuzzParity(f *testing.F) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		want := sshdconfig.Parse(src)
		got := ast.Parse(src)
		if len(got.Lines) != len(want.Lines) {
			t.Fatalf("%d lines, sshdconfig has %d", len(got.Lines), len(want.Lines))
		}
		for i, wl := range want.Lines {
			n := got.Lines[i]
			info := n.Info()
			var keyword, value string
			var args []string
			var err error
			if d, ok := n.(*ast.Directive); ok {
				keyword, value, args = d.Keyword.Text, d.Value.Text, d.ArgValues()
				if d.Err != nil {
					err = d.Err.Err
				}
			}
			if info.Raw != wl.Raw || info.Num != wl.Num || keyword != wl.Keyword || value != wl.Value ||
				!reflect.DeepEqual(args, nilIfEmpty(wl.Args)) || errText(err) != errText(wl.Err) || info.Block != wl.Match {
				t.Fatalf("line %d differs:\nast:        %q %d %q %q %q %v %d\nsshdconfig: %q %d %q %q %q %v %d",
					i+1, info.Raw, info.Num, keyword, value, args, err, info.Block,
					wl.Raw, wl.Num, wl.Keyword, wl.Value, wl.Args, wl.Err, wl.Match)
			}
			if d, ok := n.(*ast.Directive); ok {
				wantArgs, wantErr := sshdconfig.SplitArgs(d.Value.Text)
				gotArgs, gotErr := ast.SplitArgs(d.Value.Text)
				if !reflect.DeepEqual(gotArgs, wantArgs) || (gotErr == nil) != (wantErr == nil) {
					t.Fatalf("SplitArgs(%q) = %q %v, sshdconfig %q %v", d.Value.Text, gotArgs, gotErr, wantArgs, wantErr)
				}
			}
		}
	})
}

// errText compares errors by text: until sshdconfig uses ast.ErrQuotes the
// two packages have separate sentinels with the same message.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}
