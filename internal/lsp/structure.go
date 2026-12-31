package lsp

import (
	"strings"

	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"

	"sshd-config/internal/ast"
	"sshd-config/internal/lint"
)

// --- document and workspace symbols ---

func (s *Server) documentSymbol(p *protocol.DocumentSymbolParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.viewLocked(p.TextDocument.URI)
	if v == nil {
		return protocol.DocumentSymbolSlice{}, nil
	}
	out := protocol.DocumentSymbolSlice{}
	for _, b := range v.file.Blocks {
		var children []protocol.DocumentSymbol
		for _, n := range b.Lines {
			d, ok := n.(*ast.Directive)
			if !ok || d == b.Match {
				continue
			}
			children = append(children, s.directiveSymbol(v, d))
		}
		if b.Match == nil {
			if len(children) == 0 {
				continue
			}
			out = append(out, protocol.DocumentSymbol{
				Name:           "Global",
				Kind:           protocol.SymbolKindNamespace,
				Range:          v.idx.rng(b.Span),
				SelectionRange: v.idx.rng(children0Span(b)),
				Children:       children,
			})
			continue
		}
		name := strings.TrimSpace(b.Match.Keyword.Text + " " + b.Match.Value.Text)
		out = append(out, protocol.DocumentSymbol{
			Name:           name,
			Kind:           protocol.SymbolKindNamespace,
			Range:          v.idx.rng(b.Span),
			SelectionRange: v.idx.rng(b.Match.Keyword.Span),
			Children:       children,
		})
	}
	return out, nil
}

// children0Span is the span of the first directive in a block.
func children0Span(b *ast.Block) ast.Span {
	for _, n := range b.Lines {
		if d, ok := n.(*ast.Directive); ok {
			return d.Keyword.Span
		}
	}
	return b.Span
}

func (s *Server) directiveSymbol(v *view, d *ast.Directive) protocol.DocumentSymbol {
	sym := protocol.DocumentSymbol{
		Name:           d.Keyword.Text,
		Kind:           protocol.SymbolKindProperty,
		Range:          v.idx.rng(d.Span),
		SelectionRange: v.idx.rng(d.Keyword.Span),
	}
	if d.Value.Text != "" {
		detail := d.Value.Text
		sym.Detail = &detail
	}
	return sym
}

func (s *Server) workspaceSymbol(p *protocol.WorkspaceSymbolParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := strings.ToLower(p.Query)
	out := protocol.SymbolInformationSlice{}
	seen := map[string]bool{}
	add := func(u uri.URI, f *ast.File, idx *lineIndex) {
		for _, n := range f.Lines {
			d, ok := n.(*ast.Directive)
			if !ok {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(d.Keyword.Text), q) && !strings.Contains(strings.ToLower(d.Value.Text), q) {
				continue
			}
			sym := protocol.SymbolInformation{Location: protocol.Location{URI: u, Range: idx.rng(d.Span)}}
			sym.Name = strings.TrimSpace(d.Keyword.Text + " " + d.Value.Text)
			sym.Kind = protocol.SymbolKindProperty
			out = append(out, sym)
		}
	}
	for _, u := range sortedDocs(s.docs) {
		d := s.docs[u]
		if !s.isPrimary(d) {
			continue
		}
		seen[d.canon] = true
		add(uri.URI(d.uri), ast.Parse(d.buf.data), newLineIndex(d.buf.data, s.utf8))
	}
	for _, k := range sortedKeys(s.analyses) {
		a := s.analyses[k]
		if a.result == nil {
			continue
		}
		for canon, path := range a.files {
			if seen[canon] || !s.globalScope(canon) {
				continue
			}
			f := a.result.Files[path]
			u := s.uriFor(canon)
			if f == nil || u == "" {
				continue
			}
			seen[canon] = true
			add(uri.URI(u), f, a.index[path])
		}
	}
	return out, nil
}

func sortedDocs(m map[string]*document) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// --- selection ranges ---

func (s *Server) selectionRange(p *protocol.SelectionRangeParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.viewLocked(p.TextDocument.URI)
	out := []protocol.SelectionRange{}
	if v == nil {
		return out, nil
	}
	for _, pos := range p.Positions {
		off := v.idx.offset(pos)
		var spans []ast.Span // outermost first
		n, part := v.file.At(off)
		if n == nil {
			out = append(out, protocol.SelectionRange{Range: protocol.Range{Start: pos, End: pos}})
			continue
		}
		info := n.Info()
		if info.Block < len(v.file.Blocks) {
			if b := v.file.Blocks[info.Block]; b.Span != (ast.Span{}) {
				spans = append(spans, b.Span)
			}
		}
		spans = append(spans, info.Span)
		if d, ok := n.(*ast.Directive); ok && part.Kind == ast.PartArg {
			spans = append(spans, d.Value.Span)
			a := d.Args[part.Arg]
			spans = append(spans, a.Span)
			if lint.Algorithms(s.cfg.distro, d.Keyword.Text) != nil {
				for _, sp := range lint.NameSpans(a) {
					if sp.Contains(off) && sp != a.Span {
						spans = append(spans, sp)
					}
				}
			}
		} else if d, ok := n.(*ast.Directive); ok && part.Kind == ast.PartKeyword {
			spans = append(spans, d.Keyword.Span)
		}
		var cur *protocol.SelectionRange
		var last ast.Span
		for _, sp := range spans {
			if sp == last {
				continue
			}
			last = sp
			cur = &protocol.SelectionRange{Range: v.idx.rng(sp), Parent: cur}
		}
		out = append(out, *cur)
	}
	return out, nil
}

// --- document links ---

func (s *Server) documentLink(p *protocol.DocumentLinkParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.viewLocked(p.TextDocument.URI)
	out := []protocol.DocumentLink{}
	if v == nil {
		return out, nil
	}
	for _, n := range v.file.Lines {
		d, ok := n.(*ast.Directive)
		if !ok || d.Err != nil || lint.CanonicalKeyword(d.Keyword.Text) != "Include" {
			continue
		}
		for _, a := range d.Args {
			for _, t := range s.includeTargets(v, a.Span) {
				target := s.targetURI(t)
				tip := t.path
				out = append(out, protocol.DocumentLink{Range: v.idx.rng(a.Span), Target: &target, Tooltip: &tip})
			}
		}
	}
	return out, nil
}

// --- folding ---

func (s *Server) foldingRange(p *protocol.FoldingRangeParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.viewLocked(p.TextDocument.URI)
	out := []protocol.FoldingRange{}
	if v == nil {
		return out, nil
	}
	for _, b := range v.file.Blocks {
		if b.Match == nil {
			continue
		}
		end := lastContent(b)
		start := v.idx.position(b.Match.Span.Start.Offset).Line
		stop := v.idx.position(end).Line
		if stop > start {
			out = append(out, protocol.FoldingRange{StartLine: start, EndLine: stop, Kind: protocol.FoldingRangeKindRegion})
		}
	}
	runStart, runEnd := -1, -1
	flush := func() {
		if runStart >= 0 {
			start := v.idx.position(runStart).Line
			stop := v.idx.position(runEnd).Line
			if stop > start {
				out = append(out, protocol.FoldingRange{StartLine: start, EndLine: stop, Kind: protocol.FoldingRangeKindComment})
			}
		}
		runStart, runEnd = -1, -1
	}
	for _, n := range v.file.Lines {
		c, ok := n.(*ast.CommentLine)
		if !ok {
			flush()
			continue
		}
		if runStart < 0 {
			runStart = c.Span.Start.Offset
		}
		runEnd = c.Span.End.Offset
	}
	flush()
	return out, nil
}

// lastContent is the end offset of the last non-blank line of a block.
func lastContent(b *ast.Block) int {
	for i := len(b.Lines) - 1; i >= 0; i-- {
		if _, blank := b.Lines[i].(*ast.Blank); !blank {
			return b.Lines[i].Info().Span.End.Offset
		}
	}
	return b.Span.End.Offset
}

// --- semantic tokens ---

func (s *Server) semanticTokens(u uri.URI, rng *protocol.Range) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.viewLocked(u)
	if v == nil {
		return &protocol.SemanticTokens{Data: []uint32{}}, nil
	}
	d := s.cfg.distro
	data := []uint32{}
	var prevLine, prevChar uint32
	emit := func(sp ast.Span, typ int, mods uint32) {
		start := v.idx.position(sp.Start.Offset)
		end := v.idx.position(sp.End.Offset)
		if start.Line != end.Line || end.Character <= start.Character {
			return
		}
		if rng != nil && (start.Line < rng.Start.Line || start.Line > rng.End.Line) {
			return
		}
		dl := start.Line - prevLine
		dc := start.Character
		if dl == 0 {
			dc -= prevChar
		}
		data = append(data, dl, dc, end.Character-start.Character, uint32(typ), mods)
		prevLine, prevChar = start.Line, start.Character
	}
	for _, n := range v.file.Lines {
		switch n := n.(type) {
		case *ast.CommentLine:
			emit(n.Comment.Span, tokComment, 0)
		case *ast.Directive:
			var mods uint32
			if info, ok := lint.LookupKeyword(d, n.Keyword.Text); ok && info.Status != "supported" {
				mods = 1
			}
			emit(n.Keyword.Span, tokKeyword, mods)
			if n.Sep != nil {
				emit(n.Sep.Span, tokOperator, 0)
			}
			for _, a := range n.Args {
				emit(a.Span, tokParameter, 0)
			}
			if n.Comment != nil {
				emit(n.Comment.Span, tokComment, 0)
			}
		}
	}
	return &protocol.SemanticTokens{Data: data}, nil
}
