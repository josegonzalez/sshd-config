package lsp

import (
	"sort"
	"unicode/utf16"
	"unicode/utf8"

	"go.lsp.dev/protocol"

	"sshd-config/internal/ast"
)

// lineIndex maps byte offsets in a buffer to LSP positions. Lines end at
// "\n", "\r\n" or a lone "\r", as LSP counts them, independent of how the
// sshd_config parser splits lines.
type lineIndex struct {
	src    []byte
	starts []int
	utf8   bool
}

func newLineIndex(src []byte, utf8Encoding bool) *lineIndex {
	starts := []int{0}
	for i := 0; i < len(src); i++ {
		switch src[i] {
		case '\n':
			starts = append(starts, i+1)
		case '\r':
			if i+1 < len(src) && src[i+1] == '\n' {
				i++
			}
			starts = append(starts, i+1)
		}
	}
	return &lineIndex{src: src, starts: starts, utf8: utf8Encoding}
}

// lineEnd is the offset where line's content ends, before its terminator.
func (x *lineIndex) lineEnd(line int) int {
	if line+1 >= len(x.starts) {
		return len(x.src)
	}
	end := x.starts[line+1] - 1
	if x.src[end] == '\n' && end > x.starts[line] && x.src[end-1] == '\r' {
		end--
	}
	return end
}

// position converts a byte offset to an LSP position.
func (x *lineIndex) position(offset int) protocol.Position {
	if offset < 0 {
		offset = 0
	}
	if offset > len(x.src) {
		offset = len(x.src)
	}
	line := sort.Search(len(x.starts), func(i int) bool { return x.starts[i] > offset }) - 1
	start := x.starts[line]
	if end := x.lineEnd(line); offset > end {
		offset = end
	}
	return protocol.Position{Line: uint32(line), Character: uint32(x.units(x.src[start:offset]))}
}

func (x *lineIndex) units(b []byte) int {
	if x.utf8 {
		return len(b)
	}
	n := 0
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		b = b[size:]
		if r >= 0x10000 && r != utf8.RuneError {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// offset converts an LSP position to a byte offset, clamping to the line.
func (x *lineIndex) offset(p protocol.Position) int {
	line := int(p.Line)
	if line >= len(x.starts) {
		return len(x.src)
	}
	start, end := x.starts[line], x.lineEnd(line)
	want := int(p.Character)
	if x.utf8 {
		if start+want > end {
			return end
		}
		return start + want
	}
	n, i := 0, start
	for i < end && n < want {
		r, size := utf8.DecodeRune(x.src[i:end])
		if r >= 0x10000 && r != utf8.RuneError {
			n += len(utf16.Encode([]rune{r}))
		} else {
			n++
		}
		i += size
	}
	return i
}

func (x *lineIndex) rng(s ast.Span) protocol.Range {
	return protocol.Range{Start: x.position(s.Start.Offset), End: x.position(s.End.Offset)}
}

func (x *lineIndex) offsets(r protocol.Range) (int, int) {
	start, end := x.offset(r.Start), x.offset(r.End)
	if end < start {
		end = start
	}
	return start, end
}
