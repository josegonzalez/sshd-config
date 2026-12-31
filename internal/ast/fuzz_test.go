package ast_test

import (
	"bytes"
	"testing"

	"sshd-config/internal/ast"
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
