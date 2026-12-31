package lsp

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-json-experiment/json/jsontext"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"
)

func td(u string) protocol.TextDocumentIdentifier {
	return protocol.TextDocumentIdentifier{URI: uri.URI(u)}
}

func tdp(u string, line, char uint32) protocol.TextDocumentPositionParams {
	return protocol.TextDocumentPositionParams{TextDocument: td(u), Position: protocol.Position{Line: line, Character: char}}
}

// get calls method and decodes the result into T.
func get[T any](c *testClient, method string, params any) T {
	c.t.Helper()
	var raw jsontext.Value
	if err := c.call(method, params, &raw); err != nil {
		c.t.Fatalf("%s: %v", method, err)
	}
	var out T
	if err := protocol.Unmarshal(raw, &out); err != nil {
		c.t.Fatalf("%s: decode %s: %v", method, raw, err)
	}
	return out
}

func labels(items []protocol.CompletionItem) []string {
	var out []string
	for _, i := range items {
		out = append(out, i.Label)
	}
	return out
}

func TestCompletion(t *testing.T) {
	dir := tempDir(t)
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04"})
	u := c.open(filepath.Join(dir, "sshd_config"), "Po\nCiphers aes128-ctr,\nMatch User x\n  Po\nPasswordAuthentication \n")
	list := get[protocol.CompletionList](c, "textDocument/completion", &protocol.CompletionParams{TextDocumentPositionParams: tdp(u, 0, 2)})
	got := labels(list.Items)
	if !slices.Contains(got, "Port") || !slices.Contains(got, "PasswordAuthentication") {
		t.Errorf("keywords at top level: %v", got)
	}
	list = get[protocol.CompletionList](c, "textDocument/completion", &protocol.CompletionParams{TextDocumentPositionParams: tdp(u, 3, 4)})
	got = labels(list.Items)
	if slices.Contains(got, "Port") || !slices.Contains(got, "PasswordAuthentication") {
		t.Errorf("keywords in Match: Port offered=%v", slices.Contains(got, "Port"))
	}
	list = get[protocol.CompletionList](c, "textDocument/completion", &protocol.CompletionParams{TextDocumentPositionParams: tdp(u, 1, 19)})
	got = labels(list.Items)
	if slices.Contains(got, "aes128-ctr") || !slices.Contains(got, "aes256-ctr") {
		t.Errorf("cipher list: %v", got)
	}
	for _, i := range list.Items {
		if i.Label == "aes256-ctr" {
			te := i.TextEdit.(*protocol.TextEdit)
			if te.Range.Start.Character != 19 {
				t.Errorf("cipher edit range %+v", te.Range)
			}
		}
	}
	list = get[protocol.CompletionList](c, "textDocument/completion", &protocol.CompletionParams{TextDocumentPositionParams: tdp(u, 4, 23)})
	if got := labels(list.Items); !slices.Contains(got, "yes") || !slices.Contains(got, "no") {
		t.Errorf("values: %v", got)
	}
	list = get[protocol.CompletionList](c, "textDocument/completion", &protocol.CompletionParams{TextDocumentPositionParams: tdp(u, 2, 6)})
	if got := labels(list.Items); !slices.Contains(got, "user") || !slices.Contains(got, "address=") {
		t.Errorf("match criteria: %v", got)
	}
}

func hoverText(h *protocol.Hover) string {
	if h == nil {
		return ""
	}
	if m, ok := h.Contents.(*protocol.MarkupContent); ok {
		return m.Value
	}
	return ""
}

func TestHoverDefinitionAndOverrides(t *testing.T) {
	dir := writeFiles(t, tempDir(t), map[string]string{"a.conf": "X11Forwarding no\n"})
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04"})
	src := "Include a.conf\nX11Forwarding yes\nCiphers aes128-ctr,aes128-cbc\n"
	u := c.open(filepath.Join(dir, "sshd_config"), src)
	inc := fileURI(filepath.Join(dir, "a.conf"))
	c.waitFor("duplicate finding", func() bool { return len(c.diags[u]) > 0 })
	c.settle()

	h := get[*protocol.Hover](c, "textDocument/hover", &protocol.HoverParams{TextDocumentPositionParams: tdp(u, 1, 2)})
	text := hoverText(h)
	if !strings.Contains(text, "X11Forwarding") || !strings.Contains(text, "Overridden by a.conf:1") || !strings.Contains(text, "first value") {
		t.Errorf("keyword hover: %q", text)
	}
	h = get[*protocol.Hover](c, "textDocument/hover", &protocol.HoverParams{TextDocumentPositionParams: tdp(u, 0, 10)})
	if text := hoverText(h); !strings.Contains(text, "a.conf") {
		t.Errorf("include hover: %q", text)
	}
	h = get[*protocol.Hover](c, "textDocument/hover", &protocol.HoverParams{TextDocumentPositionParams: tdp(u, 2, 22)})
	if text := hoverText(h); !strings.Contains(text, "`aes128-cbc` is supported") || !strings.Contains(text, "not recommended") {
		t.Errorf("algorithm hover: %q", text)
	}

	for _, m := range []string{"textDocument/definition", "textDocument/declaration"} {
		locs := get[[]protocol.Location](c, m, &protocol.DefinitionParams{TextDocumentPositionParams: tdp(u, 0, 10)})
		if len(locs) != 1 || string(locs[0].URI) != inc {
			t.Errorf("%s on include: %+v", m, locs)
		}
		locs = get[[]protocol.Location](c, m, &protocol.DefinitionParams{TextDocumentPositionParams: tdp(u, 1, 2)})
		if len(locs) != 1 || string(locs[0].URI) != inc || locs[0].Range.Start.Line != 0 {
			t.Errorf("%s on overridden keyword: %+v", m, locs)
		}
	}

	refs := get[[]protocol.Location](c, "textDocument/references", &protocol.ReferenceParams{TextDocumentPositionParams: tdp(u, 1, 2)})
	if len(refs) != 2 {
		t.Errorf("references: %+v", refs)
	}
	hl := get[[]protocol.DocumentHighlight](c, "textDocument/documentHighlight", &protocol.DocumentHighlightParams{TextDocumentPositionParams: tdp(u, 1, 2)})
	if len(hl) != 1 {
		t.Errorf("highlights: %+v", hl)
	}

	hints := get[[]protocol.InlayHint](c, "textDocument/inlayHint", &protocol.InlayHintParams{TextDocument: td(u), Range: protocol.Range{End: protocol.Position{Line: 10}}})
	if len(hints) != 1 || hints[0].Position.Line != 1 {
		t.Errorf("inlay hints: %+v", hints)
	}
	lenses := get[[]protocol.CodeLens](c, "textDocument/codeLens", &protocol.CodeLensParams{TextDocument: td(u)})
	if len(lenses) != 1 || lenses[0].Command.Command != openLocationCommand {
		t.Fatalf("code lenses: %+v", lenses)
	}
	var loc protocol.Location
	if err := protocol.Unmarshal(lenses[0].Command.Arguments[0], &loc); err != nil {
		t.Fatal(err)
	}
	if err := c.call("workspace/executeCommand", &protocol.ExecuteCommandParams{Command: openLocationCommand, Arguments: lenses[0].Command.Arguments}, nil); err != nil {
		t.Fatal(err)
	}
	c.waitFor("showDocument", func() bool { return len(c.documents) == 1 && c.documents[0] == inc })

	links := get[[]protocol.DocumentLink](c, "textDocument/documentLink", &protocol.DocumentLinkParams{TextDocument: td(u)})
	if len(links) != 1 || string(*links[0].Target) != inc {
		t.Errorf("links: %+v", links)
	}

	// After an edit and before its run, analysis-based features give
	// nothing.
	hold := make(chan struct{})
	c.s.mu.Lock()
	c.s.beforeAnalyze = func(string) { <-hold }
	c.s.mu.Unlock()
	c.change(u, 2, src+"# edit\n")
	if hints := get[[]protocol.InlayHint](c, "textDocument/inlayHint", &protocol.InlayHintParams{TextDocument: td(u), Range: protocol.Range{End: protocol.Position{Line: 10}}}); len(hints) != 0 {
		t.Errorf("inlay hints from an old snapshot: %+v", hints)
	}
	c.mu.Lock()
	before := c.refreshes["workspace/inlayHint/refresh"]
	c.mu.Unlock()
	close(hold)
	c.waitFor("inlay hint refresh", func() bool {
		return c.refreshes["workspace/inlayHint/refresh"] > before && c.refreshes["workspace/codeLens/refresh"] > 0
	})
}

func TestNoOverrideForFileIncludedTwice(t *testing.T) {
	dir := writeFiles(t, tempDir(t), map[string]string{"a.conf": "X11Forwarding no\n"})
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04"})
	u := c.open(filepath.Join(dir, "sshd_config"), "Include a.conf\nInclude a.conf\n")
	inc := c.open(filepath.Join(dir, "a.conf"), "X11Forwarding no\n")
	c.waitFor("duplicate finding", func() bool { return len(c.diags[inc]) > 0 })
	_ = u
	hints := get[[]protocol.InlayHint](c, "textDocument/inlayHint", &protocol.InlayHintParams{TextDocument: td(inc), Range: protocol.Range{End: protocol.Position{Line: 10}}})
	if len(hints) != 0 {
		t.Errorf("hints: %+v", hints)
	}
	actions := get[[]protocol.CodeAction](c, "textDocument/codeAction", &protocol.CodeActionParams{TextDocument: td(inc), Range: protocol.Range{End: protocol.Position{Line: 1}}})
	for _, a := range actions {
		if strings.Contains(a.Title, "Delete") || strings.Contains(a.Title, "Remove") {
			t.Errorf("unexpected action %q", a.Title)
		}
	}
}

func TestUntitledOverrideAndDeleteFix(t *testing.T) {
	c := newClient(t, clientOpts{distro: "ubuntu-24.04"})
	u := "untitled:Untitled-3"
	c.openURI(u, "X11Forwarding no\nX11Forwarding yes\n")
	c.waitFor("duplicate", func() bool { return len(c.diags[u]) == 1 })
	hints := get[[]protocol.InlayHint](c, "textDocument/inlayHint", &protocol.InlayHintParams{TextDocument: td(u), Range: protocol.Range{End: protocol.Position{Line: 10}}})
	if len(hints) != 1 {
		t.Errorf("hints: %+v", hints)
	}
	actions := get[[]protocol.CodeAction](c, "textDocument/codeAction", &protocol.CodeActionParams{TextDocument: td(u), Range: protocol.Range{Start: protocol.Position{Line: 1}, End: protocol.Position{Line: 1, Character: 3}}})
	if len(actions) != 1 || actions[0].Edit == nil || len(actions[0].Edit.Changes[uri.URI(u)]) != 1 {
		t.Errorf("actions: %+v", actions)
	}
}

func TestCodeActions(t *testing.T) {
	dir := tempDir(t)
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04"})
	src := "KeepAlive yes\nProtocol 2\nPasswordAuthentication yes\nCiphers aes128-ctr,arcfour\nX11Forwarding no\nX11Forwarding yes\n"
	u := c.open(filepath.Join(dir, "sshd_config"), src)
	c.waitFor("findings", func() bool { return len(c.diags[u]) >= 5 })
	all := protocol.Range{End: protocol.Position{Line: 6}}
	actions := get[[]protocol.CodeAction](c, "textDocument/codeAction", &protocol.CodeActionParams{TextDocument: td(u), Range: all})
	var titles []string
	for _, a := range actions {
		titles = append(titles, a.Title)
	}
	if len(actions) < 5 {
		t.Errorf("quick fixes: %v", titles)
	}
	fixAll := get[[]protocol.CodeAction](c, "textDocument/codeAction", &protocol.CodeActionParams{
		TextDocument: td(u), Range: all,
		Context: protocol.CodeActionContext{Only: []protocol.CodeActionKind{fixAllKind}},
	})
	if len(fixAll) != 1 {
		t.Fatalf("fixAll: %+v", fixAll)
	}
	got := applyEdits(t, src, fixAll[0].Edit.Changes[uri.URI(u)])
	want := "TCPKeepAlive yes\nPasswordAuthentication yes\nCiphers aes128-ctr,arcfour\nX11Forwarding no\nX11Forwarding yes\n"
	if got != want {
		t.Errorf("fixAll result:\n%s\nwant:\n%s", got, want)
	}
}

// applyEdits applies non-overlapping edits to an ASCII, LF-only document.
func applyEdits(t *testing.T, src string, edits []protocol.TextEdit) string {
	t.Helper()
	idx := newLineIndex([]byte(src), false)
	slices.SortFunc(edits, func(a, b protocol.TextEdit) int {
		return idx.offset(b.Range.Start) - idx.offset(a.Range.Start)
	})
	for _, e := range edits {
		s, en := idx.offset(e.Range.Start), idx.offset(e.Range.End)
		src = src[:s] + e.NewText + src[en:]
	}
	return src
}

func TestFormatting(t *testing.T) {
	dir := tempDir(t)
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04", initOptions: `{"matchIndent":"  "}`})
	src := "port=22  \r\nBanner==foo\nkeepalive = yes\nMatch User x\n\tX11Forwarding   no\n# comment  \n"
	u := c.open(filepath.Join(dir, "sshd_config"), src)
	c.settle()
	edits := get[[]protocol.TextEdit](c, "textDocument/formatting", &protocol.DocumentFormattingParams{TextDocument: td(u)})
	got := applyEdits(t, src, edits)
	want := "Port 22\r\nBanner==foo\nKeepAlive yes\nMatch User x\n  X11Forwarding no\n# comment  \n"
	if got != want {
		t.Errorf("formatting:\n%q\nwant\n%q", got, want)
	}
	edits = get[[]protocol.TextEdit](c, "textDocument/rangeFormatting", &protocol.DocumentRangeFormattingParams{TextDocument: td(u), Range: protocol.Range{Start: protocol.Position{Line: 2}, End: protocol.Position{Line: 2, Character: 1}}})
	if len(edits) != 1 || edits[0].NewText != "KeepAlive yes" {
		t.Errorf("range formatting: %+v", edits)
	}
	c.change(u, 2, "Match User x\n\n")
	edits = get[[]protocol.TextEdit](c, "textDocument/onTypeFormatting", &protocol.DocumentOnTypeFormattingParams{TextDocument: td(u), Position: protocol.Position{Line: 1}, Ch: "\n"})
	if len(edits) != 1 || edits[0].NewText != "  " {
		t.Errorf("on-type: %+v", edits)
	}
}

func TestStructureFeatures(t *testing.T) {
	dir := tempDir(t)
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04"})
	src := "# a\n# b\nPort 22\nCiphers aes128-ctr,aes256-ctr\nMatch User x\n  X11Forwarding no\n  AllowTcpForwarding no # c\n"
	u := c.open(filepath.Join(dir, "sshd_config"), src)

	syms := get[[]protocol.DocumentSymbol](c, "textDocument/documentSymbol", &protocol.DocumentSymbolParams{TextDocument: td(u)})
	if len(syms) != 2 || syms[0].Name != "Global" || len(syms[0].Children) != 2 || syms[1].Name != "Match User x" || len(syms[1].Children) != 2 {
		t.Errorf("symbols: %+v", syms)
	}
	ws := get[[]protocol.SymbolInformation](c, "workspace/symbol", &protocol.WorkspaceSymbolParams{Query: "aes256"})
	if len(ws) != 1 || ws[0].Location.Range.Start.Line != 3 {
		t.Errorf("workspace symbols: %+v", ws)
	}
	folds := get[[]protocol.FoldingRange](c, "textDocument/foldingRange", &protocol.FoldingRangeParams{TextDocument: td(u)})
	if len(folds) != 2 {
		t.Errorf("folds: %+v", folds)
	}
	sel := get[[]protocol.SelectionRange](c, "textDocument/selectionRange", &protocol.SelectionRangeParams{TextDocument: td(u), Positions: []protocol.Position{{Line: 3, Character: 22}}})
	depth := 0
	for r := &sel[0]; r != nil; r = r.Parent {
		depth++
	}
	if len(sel) != 1 || sel[0].Range.Start.Character != 19 || depth != 4 {
		t.Errorf("selection: %+v depth %d", sel, depth)
	}
	toks := get[protocol.SemanticTokens](c, "textDocument/semanticTokens/full", &protocol.SemanticTokensParams{TextDocument: td(u)})
	if len(toks.Data)%5 != 0 || len(toks.Data)/5 != 14 {
		t.Errorf("tokens: %d values", len(toks.Data))
	}
	toks = get[protocol.SemanticTokens](c, "textDocument/semanticTokens/range", &protocol.SemanticTokensRangeParams{TextDocument: td(u), Range: protocol.Range{Start: protocol.Position{Line: 2}, End: protocol.Position{Line: 2, Character: 7}}})
	if len(toks.Data) != 10 || toks.Data[0] != 2 {
		t.Errorf("range tokens: %v", toks.Data)
	}
}
