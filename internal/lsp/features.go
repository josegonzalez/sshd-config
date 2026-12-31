package lsp

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/go-json-experiment/json/jsontext"
	"go.lsp.dev/jsonrpc2"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"

	"sshd-config/internal/ast"
	"sshd-config/internal/lint"
)

// fixAllKind is the source action that applies every safe fix.
const fixAllKind protocol.CodeActionKind = "source.fixAll.sshd-config"

var (
	tokenTypes     = []string{"keyword", "operator", "parameter", "comment"}
	tokenModifiers = []string{"deprecated"}
)

const (
	tokKeyword = iota
	tokOperator
	tokParameter
	tokComment
)

// dispatchFeature handles the language feature requests.
func (s *Server) dispatchFeature(ctx context.Context, req *jsonrpc2.Request) (any, bool, error) {
	var (
		r   any
		err error
	)
	switch req.Method() {
	case "textDocument/completion":
		r, err = handle(req, s.completion)
	case "textDocument/hover":
		r, err = handle(req, s.hover)
	case "textDocument/definition":
		r, err = handle(req, func(p *protocol.DefinitionParams) (any, error) { return s.definition(p.TextDocumentPositionParams) })
	case "textDocument/declaration":
		r, err = handle(req, func(p *protocol.DeclarationParams) (any, error) { return s.definition(p.TextDocumentPositionParams) })
	case "textDocument/references":
		r, err = handle(req, s.references)
	case "textDocument/documentHighlight":
		r, err = handle(req, s.documentHighlight)
	case "textDocument/documentSymbol":
		r, err = handle(req, s.documentSymbol)
	case "workspace/symbol":
		r, err = handle(req, s.workspaceSymbol)
	case "textDocument/selectionRange":
		r, err = handle(req, s.selectionRange)
	case "textDocument/documentLink":
		r, err = handle(req, s.documentLink)
	case "textDocument/foldingRange":
		r, err = handle(req, s.foldingRange)
	case "textDocument/codeAction":
		r, err = handle(req, s.codeAction)
	case "textDocument/formatting":
		r, err = handle(req, func(p *protocol.DocumentFormattingParams) (any, error) { return s.format(p.TextDocument.URI, nil) })
	case "textDocument/rangeFormatting":
		r, err = handle(req, func(p *protocol.DocumentRangeFormattingParams) (any, error) {
			return s.format(p.TextDocument.URI, &p.Range)
		})
	case "textDocument/onTypeFormatting":
		r, err = handle(req, s.onTypeFormatting)
	case "textDocument/semanticTokens/full":
		r, err = handle(req, func(p *protocol.SemanticTokensParams) (any, error) { return s.semanticTokens(p.TextDocument.URI, nil) })
	case "textDocument/semanticTokens/range":
		r, err = handle(req, func(p *protocol.SemanticTokensRangeParams) (any, error) {
			return s.semanticTokens(p.TextDocument.URI, &p.Range)
		})
	case "textDocument/inlayHint":
		r, err = handle(req, s.inlayHint)
	case "textDocument/codeLens":
		r, err = handle(req, s.codeLens)
	case "workspace/executeCommand":
		r, err = handle(req, s.executeCommand)
	default:
		return nil, false, nil
	}
	return r, true, err
}

func handle[T any](req *jsonrpc2.Request, fn func(*T) (any, error)) (any, error) {
	p, err := decode[T](req)
	if err != nil {
		return nil, err
	}
	return fn(p)
}

// featureCapabilities advertises the language features.
func (s *Server) featureCapabilities(caps *protocol.ServerCapabilities) {
	caps.CompletionProvider = &protocol.CompletionOptions{TriggerCharacters: []string{" ", ",", "=", "+", "-", "^"}}
	caps.HoverProvider = protocol.Boolean(true)
	caps.DefinitionProvider = protocol.Boolean(true)
	caps.DeclarationProvider = protocol.Boolean(true)
	caps.ReferencesProvider = protocol.Boolean(true)
	caps.DocumentHighlightProvider = protocol.Boolean(true)
	caps.DocumentSymbolProvider = protocol.Boolean(true)
	caps.WorkspaceSymbolProvider = protocol.Boolean(true)
	caps.SelectionRangeProvider = protocol.Boolean(true)
	caps.DocumentLinkProvider = &protocol.DocumentLinkOptions{}
	caps.FoldingRangeProvider = protocol.Boolean(true)
	caps.CodeActionProvider = &protocol.CodeActionOptions{CodeActionKinds: []protocol.CodeActionKind{protocol.CodeActionKindQuickFix, fixAllKind}}
	caps.DocumentFormattingProvider = protocol.Boolean(true)
	caps.DocumentRangeFormattingProvider = protocol.Boolean(true)
	caps.DocumentOnTypeFormattingProvider = protocol.DocumentOnTypeFormattingOptions{FirstTriggerCharacter: "\n"}
	caps.SemanticTokensProvider = &protocol.SemanticTokensOptions{
		Legend: protocol.SemanticTokensLegend{TokenTypes: tokenTypes, TokenModifiers: tokenModifiers},
		Range:  protocol.Boolean(true),
		Full:   protocol.Boolean(true),
	}
	caps.InlayHintProvider = protocol.Boolean(true)
	if s.showDocumentSupported() {
		caps.CodeLensProvider = &protocol.CodeLensOptions{}
		caps.ExecuteCommandProvider = protocol.ExecuteCommandOptions{Commands: []string{openLocationCommand}}
	}
}

func (s *Server) showDocumentSupported() bool {
	w := s.clientCaps.Window
	return w != nil && w.ShowDocument != nil && w.ShowDocument.Support
}

// featureRefresh asks the client to refresh inlay hints and code lenses,
// which depend on analyses.
func (s *Server) featureRefresh() {
	s.mu.Lock()
	w := s.clientCaps.Workspace
	inlay := w != nil && w.InlayHint != nil && w.InlayHint.RefreshSupport != nil && *w.InlayHint.RefreshSupport
	lens := w != nil && w.CodeLens != nil && w.CodeLens.RefreshSupport != nil && *w.CodeLens.RefreshSupport && s.showDocumentSupported()
	s.mu.Unlock()
	if inlay {
		s.request("workspace/inlayHint/refresh", s.client.InlayHintRefresh)
	}
	if lens {
		s.request("workspace/codeLens/refresh", s.client.CodeLensRefresh)
	}
}

// view is an open document parsed for a request. It is built under the
// server lock and holds only immutable data.
type view struct {
	doc  *document
	file *ast.File
	idx  *lineIndex
}

// viewLocked parses the open document at u; the lock must be held.
func (s *Server) viewLocked(u uri.URI) *view {
	d := s.docs[string(u)]
	if d == nil {
		return nil
	}
	return &view{doc: d, file: ast.Parse(d.buf.data), idx: newLineIndex(d.buf.data, s.utf8)}
}

// analysesFor lists the analyses whose last accepted run read the
// document's current buffer, for its primary URI only.
func (s *Server) analysesFor(d *document) []*analysis {
	if !s.isPrimary(d) {
		return nil
	}
	var out []*analysis
	for _, k := range sortedKeys(s.analyses) {
		a := s.analyses[k]
		if s.usable(a, d.canon) {
			out = append(out, a)
		}
	}
	return out
}

func sortedKeys(m map[akey]*analysis) []akey {
	keys := make([]akey, 0, len(m))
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

// overriddenBy returns where sshd takes the value of directive dir instead,
// when exactly one analysis reaches the document and dir was walked once
// there.
func (s *Server) overriddenBy(v *view, dir *ast.Directive) (protocol.Location, string, bool) {
	as := s.analysesFor(v.doc)
	if len(as) != 1 {
		return protocol.Location{}, "", false
	}
	a := as[0]
	name := lint.CanonicalKeyword(dir.Keyword.Text)
	if name == "" {
		return protocol.Location{}, "", false
	}
	loc := lint.Location{File: a.files[v.doc.canon], Range: dir.Keyword.Span}
	if !a.result.Reached(loc) {
		return protocol.Location{}, "", false
	}
	for _, occ := range a.result.Occurrences[name] {
		if !a.result.SameLine(occ.Location, loc) {
			continue
		}
		eff, ok := a.result.Effective[occ.Context]
		if !ok || a.result.SameLine(eff, loc) {
			return protocol.Location{}, "", false
		}
		pl, ok := s.location(a, eff)
		if !ok {
			return protocol.Location{}, "", false
		}
		return pl, fmt.Sprintf("%s:%d", filepath.Base(eff.File), eff.Range.Start.Line), true
	}
	return protocol.Location{}, "", false
}

// target is a file an Include resolved to: the path lint used and its
// canonical path.
type target struct {
	path, canon string
}

// includeTargets returns the files the Include argument at span resolves to,
// from the analyses current for the document.
func (s *Server) includeTargets(v *view, span ast.Span) []target {
	seen := map[string]bool{}
	var out []target
	for _, a := range s.analysesFor(v.doc) {
		for _, inc := range a.result.Includes {
			if a.canonOf(inc.At.File) != v.doc.canon || inc.At.Range.Start.Offset != span.Start.Offset {
				continue
			}
			for _, p := range inc.Paths {
				c := a.canonOf(p)
				if !seen[c] {
					seen[c] = true
					out = append(out, target{p, c})
				}
			}
		}
	}
	return out
}

// targetURI is the URI to open for a resolved include.
func (s *Server) targetURI(t target) uri.URI {
	if u := s.uriFor(t.canon); u != "" {
		return uri.URI(u)
	}
	return uri.File(t.path)
}

func (s *Server) executeCommand(p *protocol.ExecuteCommandParams) (any, error) {
	if p.Command != openLocationCommand || len(p.Arguments) < 1 {
		return nil, jsonrpc2.Errorf(jsonrpc2.InvalidParams, "unknown command %q", p.Command)
	}
	var loc protocol.Location
	if err := protocol.Unmarshal(p.Arguments[0], &loc); err != nil {
		return nil, jsonrpc2.Errorf(jsonrpc2.InvalidParams, "%v", err)
	}
	t := true
	s.request("window/showDocument", func(ctx context.Context) error {
		_, err := s.client.ShowDocument(ctx, &protocol.ShowDocumentParams{URI: loc.URI, TakeFocus: &t, Selection: &loc.Range})
		return err
	})
	return nil, nil
}

func locationArg(loc protocol.Location) jsontext.Value {
	b, _ := protocol.Marshal(loc)
	return jsontext.Value(b)
}

func markdown(text string) *protocol.MarkupContent {
	return &protocol.MarkupContent{Kind: protocol.MarkupKindMarkdown, Value: text}
}

func spanContains(sp ast.Span, off int) bool { return sp.Contains(off) }

func lineOf(f *ast.File, off int) ast.Node {
	n, _ := f.At(off)
	return n
}

func trimLower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
