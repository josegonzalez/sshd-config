package lsp

import (
	"fmt"
	"slices"
	"strings"

	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"

	"sshd-config/internal/ast"
	"sshd-config/internal/lint"
)

// --- completion ---

func (s *Server) completion(p *protocol.CompletionParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.viewLocked(p.TextDocument.URI)
	if v == nil {
		return &protocol.CompletionList{Items: []protocol.CompletionItem{}}, nil
	}
	off := v.idx.offset(p.Position)
	src := v.doc.buf.data
	lineStart := off
	for lineStart > 0 && src[lineStart-1] != '\n' {
		lineStart--
	}
	prefix := string(src[lineStart:off])
	block := 0
	if n := lineOf(v.file, lineStart); n != nil {
		block = n.Info().Block
	}
	d := s.cfg.distro
	rangeFrom := func(start int) protocol.Range {
		return protocol.Range{Start: v.idx.position(start), End: v.idx.position(off)}
	}

	trimmed := strings.TrimLeft(prefix, " \t")
	if !strings.ContainsAny(trimmed, " \t=") {
		if strings.HasPrefix(trimmed, "#") {
			return &protocol.CompletionList{Items: []protocol.CompletionItem{}}, nil
		}
		// A Match line itself is in the block it opens; a new line typed in
		// a Match block belongs to it.
		inMatch := block > 0
		if n := lineOf(v.file, lineStart); n != nil {
			if dir, ok := n.(*ast.Directive); ok && dir.Is("Match") {
				inMatch = dir.Block > 1
			}
		}
		return s.keywordItems(d, inMatch, rangeFrom(off-len(trimmed))), nil
	}

	kwEnd := strings.IndexAny(trimmed, " \t=")
	keyword := trimmed[:kwEnd]
	argStart := off
	for argStart > lineStart && !strings.ContainsRune(" \t=", rune(src[argStart-1])) {
		argStart--
	}
	arg := string(src[argStart:off])
	return &protocol.CompletionList{Items: s.argItems(d, keyword, arg, argStart, rangeFrom)}, nil
}

func (s *Server) keywordItems(d *lint.Distro, inMatch bool, rng protocol.Range) *protocol.CompletionList {
	var items []protocol.CompletionItem
	for _, k := range lint.Keywords(d) {
		if !k.Available || (inMatch && !k.MatchAllowed) {
			continue
		}
		item := protocol.CompletionItem{
			Label:    k.Name,
			Kind:     protocol.CompletionItemKindKeyword,
			TextEdit: &protocol.TextEdit{Range: rng, NewText: k.Name},
			SortText: protocol.NewOptional("a" + k.Name),
		}
		if k.Doc != "" {
			item.Documentation = protocol.String(k.Doc)
		}
		if k.Status != "supported" {
			item.Tags = []protocol.CompletionItemTag{protocol.CompletionItemTagDeprecated}
			item.SortText = protocol.NewOptional("z" + k.Name)
			detail := k.Status
			if k.Status == "alias" {
				detail = "old name for " + k.Target
			}
			item.Detail = protocol.NewOptional(detail)
		}
		items = append(items, item)
	}
	if s.snippetSupported() {
		items = append(items, protocol.CompletionItem{
			Label:            "Match block",
			Kind:             protocol.CompletionItemKindSnippet,
			FilterText:       protocol.NewOptional("Match"),
			SortText:         protocol.NewOptional("aMatch~"),
			InsertTextFormat: protocol.InsertTextFormatSnippet,
			TextEdit:         &protocol.TextEdit{Range: rng, NewText: "Match ${1|User,Group,Host,Address|} ${2:pattern}\n\t$0"},
		})
	}
	return &protocol.CompletionList{Items: items}
}

func (s *Server) snippetSupported() bool {
	td := s.clientCaps.TextDocument
	return td != nil && td.Completion != nil && td.Completion.CompletionItem != nil &&
		td.Completion.CompletionItem.SnippetSupport != nil && *td.Completion.CompletionItem.SnippetSupport
}

func (s *Server) argItems(d *lint.Distro, keyword, arg string, argStart int, rangeFrom func(int) protocol.Range) []protocol.CompletionItem {
	items := []protocol.CompletionItem{}
	add := func(label string, kind protocol.CompletionItemKind, sortKey string, start int) {
		items = append(items, protocol.CompletionItem{
			Label:    label,
			Kind:     kind,
			TextEdit: &protocol.TextEdit{Range: rangeFrom(start), NewText: label},
			SortText: protocol.NewOptional(sortKey + label),
		})
	}
	info, ok := lint.LookupKeyword(d, keyword)
	if !ok {
		return items
	}
	name := lint.CanonicalKeyword(keyword)
	for _, val := range info.Values {
		add(val, protocol.CompletionItemKindEnumMember, "a", argStart)
	}
	if algs := lint.Algorithms(d, keyword); algs != nil {
		prefixLen := len(arg) - len(strings.TrimLeft(arg, "+-^"))
		names := strings.Split(arg[prefixLen:], ",")
		start := argStart + len(arg) - len(names[len(names)-1])
		listed := names[:len(names)-1]
		rec := lint.RecommendedAlgorithms(d, keyword)
		for _, a := range algs {
			if slices.Contains(listed, a) {
				continue
			}
			key := "b"
			if slices.Contains(rec, a) {
				key = "a"
			}
			add(a, protocol.CompletionItemKindValue, key, start)
		}
	}
	switch name {
	case "Match":
		for _, c := range lint.MatchCriteria(d) {
			add(c, protocol.CompletionItemKindKeyword, "a", argStart)
			if c != "all" && c != "invalid-user" {
				add(c+"=", protocol.CompletionItemKindKeyword, "b", argStart)
			}
		}
	case "HostKey":
		for _, k := range lint.RecommendedHostKeys() {
			add(k, protocol.CompletionItemKindFile, "a", argStart)
		}
	}
	return items
}

// --- hover ---

func (s *Server) hover(p *protocol.HoverParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.viewLocked(p.TextDocument.URI)
	if v == nil {
		return nil, nil
	}
	n, part := v.file.At(v.idx.offset(p.Position))
	dir, ok := n.(*ast.Directive)
	if !ok {
		return nil, nil
	}
	d := s.cfg.distro
	info, known := lint.LookupKeyword(d, dir.Keyword.Text)
	switch part.Kind {
	case ast.PartKeyword:
		if !known {
			return nil, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "**%s**", info.Name)
		if info.Doc != "" {
			fmt.Fprintf(&b, "\n\n%s", info.Doc)
		}
		b.WriteString("\n\n")
		var facts []string
		if info.MatchAllowed {
			facts = append(facts, "Allowed inside a Match block")
		} else {
			facts = append(facts, "Global only")
		}
		if info.Since != "" {
			facts = append(facts, "Since OpenSSH "+info.Since)
		}
		if !info.Available {
			facts = append(facts, "Not supported on "+d.Name)
		}
		switch info.Status {
		case "alias":
			facts = append(facts, "Old name for "+info.Target)
		case "supported":
		default:
			facts = append(facts, "Status: "+info.Status)
		}
		if info.Repeatable {
			facts = append(facts, "Repeatable: each occurrence adds to the earlier ones")
		} else {
			facts = append(facts, "sshd uses the first value it sees")
		}
		if _, where, ok := s.overriddenBy(v, dir); ok {
			facts = append(facts, "Overridden by "+where)
		}
		for _, f := range facts {
			fmt.Fprintf(&b, "- %s\n", f)
		}
		rng := v.idx.rng(dir.Keyword.Span)
		return &protocol.Hover{Contents: markdown(b.String()), Range: &rng}, nil
	case ast.PartArg:
		a := dir.Args[part.Arg]
		rng := v.idx.rng(a.Span)
		if known && lint.CanonicalKeyword(dir.Keyword.Text) == "Include" {
			targets := s.includeTargets(v, a.Span)
			if len(targets) == 0 {
				return &protocol.Hover{Contents: markdown("No files matched (or not analysed yet)"), Range: &rng}, nil
			}
			var b strings.Builder
			b.WriteString("Includes:\n")
			for _, t := range targets {
				fmt.Fprintf(&b, "- `%s`\n", t.path)
			}
			return &protocol.Hover{Contents: markdown(b.String()), Range: &rng}, nil
		}
		if algs := lint.Algorithms(d, dir.Keyword.Text); algs != nil {
			off := v.idx.offset(p.Position)
			names := strings.Split(strings.TrimLeft(a.Value, "+-^"), ",")
			spans := lint.NameSpans(a)
			name := ""
			for i, sp := range spans {
				if sp.Contains(off) && i < len(names) {
					name = names[i]
					rng = v.idx.rng(sp)
				}
			}
			if name == "" {
				return nil, nil
			}
			supported := "not supported"
			if slices.Contains(algs, name) {
				supported = "supported"
			}
			text := fmt.Sprintf("`%s` is %s on %s", name, supported, d.Name)
			if rec := lint.RecommendedAlgorithms(d, dir.Keyword.Text); rec != nil {
				if slices.Contains(rec, name) {
					text += " and recommended"
				} else {
					text += " and not recommended"
				}
			}
			return &protocol.Hover{Contents: markdown(text), Range: &rng}, nil
		}
	}
	return nil, nil
}

// --- definition and declaration ---

func (s *Server) definition(p protocol.TextDocumentPositionParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.viewLocked(p.TextDocument.URI)
	if v == nil {
		return protocol.LocationSlice{}, nil
	}
	n, part := v.file.At(v.idx.offset(p.Position))
	dir, ok := n.(*ast.Directive)
	if !ok {
		return protocol.LocationSlice{}, nil
	}
	locs := protocol.LocationSlice{}
	switch part.Kind {
	case ast.PartArg:
		if lint.CanonicalKeyword(dir.Keyword.Text) == "Include" {
			for _, t := range s.includeTargets(v, dir.Args[part.Arg].Span) {
				locs = append(locs, protocol.Location{URI: s.targetURI(t)})
			}
		}
	case ast.PartKeyword:
		if loc, _, ok := s.overriddenBy(v, dir); ok {
			locs = append(locs, loc)
		}
	}
	return locs, nil
}

// --- references and highlights ---

func (s *Server) references(p *protocol.ReferenceParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.viewLocked(p.TextDocument.URI)
	if v == nil {
		return protocol.LocationSlice{}, nil
	}
	n, _ := v.file.At(v.idx.offset(p.Position))
	dir, ok := n.(*ast.Directive)
	if !ok {
		return protocol.LocationSlice{}, nil
	}
	name := lint.CanonicalKeyword(dir.Keyword.Text)
	if name == "" {
		return protocol.LocationSlice{}, nil
	}
	seen := map[string]bool{}
	locs := protocol.LocationSlice{}
	add := func(l protocol.Location) {
		key := fmt.Sprintf("%s:%d:%d", l.URI, l.Range.Start.Line, l.Range.Start.Character)
		if !seen[key] {
			seen[key] = true
			locs = append(locs, l)
		}
	}
	as := s.analysesFor(v.doc)
	for _, a := range as {
		for _, occ := range a.result.Occurrences[name] {
			if l, ok := s.location(a, occ.Location); ok {
				add(l)
			}
		}
	}
	if len(as) == 0 {
		for _, r := range s.highlights(v, name) {
			add(protocol.Location{URI: uri.URI(v.doc.uri), Range: r.Range})
		}
	}
	return locs, nil
}

func (s *Server) documentHighlight(p *protocol.DocumentHighlightParams) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.viewLocked(p.TextDocument.URI)
	if v == nil {
		return []protocol.DocumentHighlight{}, nil
	}
	n, _ := v.file.At(v.idx.offset(p.Position))
	dir, ok := n.(*ast.Directive)
	if !ok {
		return []protocol.DocumentHighlight{}, nil
	}
	name := lint.CanonicalKeyword(dir.Keyword.Text)
	if name == "" {
		return []protocol.DocumentHighlight{}, nil
	}
	return s.highlights(v, name), nil
}

func (s *Server) highlights(v *view, name string) []protocol.DocumentHighlight {
	out := []protocol.DocumentHighlight{}
	for _, n := range v.file.Lines {
		if d, ok := n.(*ast.Directive); ok && lint.CanonicalKeyword(d.Keyword.Text) == name {
			out = append(out, protocol.DocumentHighlight{Range: v.idx.rng(d.Keyword.Span), Kind: protocol.DocumentHighlightKindText})
		}
	}
	return out
}
