package lsp

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"

	"sshd-config/internal/ast"
	"sshd-config/internal/lint"
)

// --- code actions ---

func (s *Server) codeAction(p *protocol.CodeActionParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []protocol.CodeAction{}
	d := s.docs[string(p.TextDocument.URI)]
	if d == nil {
		return out, nil
	}
	wantQuick, wantFixAll := true, false
	if len(p.Context.Only) > 0 {
		wantQuick = false
		for _, k := range p.Context.Only {
			switch {
			case k == protocol.CodeActionKindQuickFix:
				wantQuick = true
			case k == fixAllKind || k == protocol.CodeActionKindSource || k == protocol.CodeActionKindSourceFixAll:
				wantFixAll = true
			}
		}
	}
	type found struct {
		a *analysis
		f lint.Finding
	}
	var findings []found
	for _, a := range s.analysesFor(d) {
		for _, f := range a.findings[d.canon] {
			if len(f.Fixes) > 0 {
				findings = append(findings, found{a, f})
			}
		}
	}
	seen := map[string]bool{}
	if wantQuick {
		for _, x := range findings {
			r := x.a.index[x.f.File].rng(x.f.Range)
			if !overlaps(r, p.Range) {
				continue
			}
			for _, fix := range x.f.Fixes {
				edit, key, ok := s.workspaceEdit(x.a, fix.Edits)
				if !ok || seen[fix.Title+key] {
					continue
				}
				seen[fix.Title+key] = true
				kind := protocol.CodeActionKindQuickFix
				preferred := fix.Safe
				out = append(out, protocol.CodeAction{
					Title:       fix.Title,
					Kind:        &kind,
					Diagnostics: []protocol.Diagnostic{s.diagnostic(x.a, x.f)},
					IsPreferred: &preferred,
					Edit:        edit,
				})
			}
		}
	}
	if wantFixAll {
		var edits []lint.Edit
		var from *analysis
		var taken []ast.Span
		for _, x := range findings {
			if from != nil && x.a != from {
				// Edits from one analysis only, so their spans share a
				// parse of the same buffer.
				continue
			}
			for _, fix := range x.f.Fixes {
				if !fix.Safe || !sameFile(x.a, fix.Edits, d.canon) {
					continue
				}
				clash := false
				for _, e := range fix.Edits {
					for _, t := range taken {
						if e.Range.Start.Offset < t.End.Offset && t.Start.Offset < e.Range.End.Offset {
							clash = true
						}
					}
				}
				if clash {
					continue
				}
				from = x.a
				for _, e := range fix.Edits {
					taken = append(taken, e.Range)
					edits = append(edits, e)
				}
			}
		}
		if len(edits) > 0 {
			sort.Slice(edits, func(i, j int) bool { return edits[i].Range.Start.Offset < edits[j].Range.Start.Offset })
			if edit, _, ok := s.workspaceEdit(from, edits); ok {
				kind := fixAllKind
				out = append(out, protocol.CodeAction{Title: "Fix all safe sshd-config problems", Kind: &kind, Edit: edit})
			}
		}
	}
	return out, nil
}

func sameFile(a *analysis, edits []lint.Edit, canon string) bool {
	for _, e := range edits {
		if a.canonOf(e.File) != canon {
			return false
		}
	}
	return true
}

func overlaps(a, b protocol.Range) bool {
	return !before(a.End, b.Start) && !before(b.End, a.Start)
}

func before(x, y protocol.Position) bool {
	return x.Line < y.Line || (x.Line == y.Line && x.Character < y.Character)
}

// workspaceEdit converts lint edits from a's run, and returns a key that
// identifies them.
func (s *Server) workspaceEdit(a *analysis, edits []lint.Edit) (*protocol.WorkspaceEdit, string, bool) {
	changes := map[uri.URI][]protocol.TextEdit{}
	var key strings.Builder
	for _, e := range edits {
		idx := a.index[e.File]
		u := s.uriFor(a.canonOf(e.File))
		if idx == nil || u == "" {
			return nil, "", false
		}
		te := protocol.TextEdit{Range: idx.rng(e.Range), NewText: e.NewText}
		changes[uri.URI(u)] = append(changes[uri.URI(u)], te)
		fmt.Fprintf(&key, "|%s:%d:%d:%q", u, e.Range.Start.Offset, e.Range.End.Offset, e.NewText)
	}
	return &protocol.WorkspaceEdit{Changes: changes}, key.String(), true
}

// --- formatting ---

func (s *Server) format(u uri.URI, rng *protocol.Range) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.viewLocked(u)
	out := []protocol.TextEdit{}
	if v == nil {
		return out, nil
	}
	indent := s.cfg.matchIndent
	for _, n := range v.file.Lines {
		d, ok := n.(*ast.Directive)
		if !ok || d.Err != nil {
			continue
		}
		// A trailing "\r" is left alone: LSP counts it as part of the line
		// terminator.
		sp := d.Span
		if strings.HasSuffix(d.Raw, "\r") {
			sp.End.Offset--
		}
		r := v.idx.rng(sp)
		if rng != nil && !overlaps(r, *rng) {
			continue
		}
		newLine, ok := formatLine(s.cfg.distro, d, indent)
		if !ok || newLine == strings.TrimSuffix(d.Raw, "\r") {
			continue
		}
		out = append(out, protocol.TextEdit{Range: r, NewText: newLine})
	}
	return out, nil
}

// formatLine returns d's line formatted, or false when it is left alone.
func formatLine(dist *lint.Distro, d *ast.Directive, matchIndent string) (string, bool) {
	info, ok := lint.LookupKeyword(dist, d.Keyword.Text)
	if !ok {
		return "", false
	}
	lead := d.Raw[:d.Keyword.Span.Start.Offset-d.Span.Start.Offset]
	if matchIndent != "" && d.Block > 0 && !d.Is("Match") {
		lead = matchIndent
	}
	var b strings.Builder
	b.WriteString(lead)
	b.WriteString(info.Name)
	if d.Value.Text != "" {
		b.WriteString(" ")
		b.WriteString(d.Value.Text)
	}
	line := b.String()
	nd := ast.ParseLine(line)
	if nd == nil || nd.Err != nil || !strings.EqualFold(nd.Keyword.Text, d.Keyword.Text) || !slices.Equal(nd.ArgValues(), d.ArgValues()) {
		return "", false
	}
	return line, true
}

func (s *Server) onTypeFormatting(p *protocol.DocumentOnTypeFormattingParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []protocol.TextEdit{}
	indent := s.cfg.matchIndent
	v := s.viewLocked(p.TextDocument.URI)
	if v == nil || indent == "" || p.Ch != "\n" {
		return out, nil
	}
	off := v.idx.offset(protocol.Position{Line: p.Position.Line})
	n := lineOf(v.file, off)
	if n == nil {
		return out, nil
	}
	info := n.Info()
	if info.Block == 0 {
		return out, nil
	}
	if d, ok := n.(*ast.Directive); ok && d.Is("Match") {
		return out, nil
	}
	ws := len(info.Raw) - len(strings.TrimLeft(info.Raw, " \t"))
	if info.Raw[:ws] == indent {
		return out, nil
	}
	r := protocol.Range{Start: v.idx.position(info.Span.Start.Offset), End: v.idx.position(info.Span.Start.Offset + ws)}
	return []protocol.TextEdit{{Range: r, NewText: indent}}, nil
}

// --- inlay hints and code lenses ---

func (s *Server) inlayHint(p *protocol.InlayHintParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []protocol.InlayHint{}
	v := s.viewLocked(p.TextDocument.URI)
	if v == nil {
		return out, nil
	}
	t := true
	for _, n := range v.file.Lines {
		d, ok := n.(*ast.Directive)
		if !ok {
			continue
		}
		end := d.Keyword.Span.End.Offset
		if d.Value.Text != "" {
			end = d.Value.Span.End.Offset
		}
		pos := v.idx.position(end)
		if pos.Line < p.Range.Start.Line || pos.Line > p.Range.End.Line {
			continue
		}
		if _, where, ok := s.overriddenBy(v, d); ok {
			out = append(out, protocol.InlayHint{Position: pos, Label: protocol.String("overridden by " + where), PaddingLeft: &t})
		}
	}
	return out, nil
}

func (s *Server) codeLens(p *protocol.CodeLensParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []protocol.CodeLens{}
	v := s.viewLocked(p.TextDocument.URI)
	if v == nil || !s.showDocumentSupported() {
		return out, nil
	}
	for _, n := range v.file.Lines {
		d, ok := n.(*ast.Directive)
		if !ok {
			continue
		}
		if loc, where, ok := s.overriddenBy(v, d); ok {
			out = append(out, protocol.CodeLens{
				Range: v.idx.rng(d.Keyword.Span),
				Command: protocol.Command{
					Title:     "overridden by " + where,
					Command:   openLocationCommand,
					Arguments: []protocol.LSPAny{locationArg(loc)},
				},
			})
		}
	}
	return out, nil
}
