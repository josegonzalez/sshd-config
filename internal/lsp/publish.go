package lsp

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"

	"sshd-config/internal/lint"
)

// under reports whether canonical path p is dir or inside it.
func under(p, dir string) bool {
	if dir == "" {
		return false
	}
	if p == dir {
		return true
	}
	return strings.HasPrefix(p, strings.TrimSuffix(dir, string(filepath.Separator))+string(filepath.Separator))
}

// globalScope reports whether p is under a workspace folder or --root.
func (s *Server) globalScope(p string) bool {
	if under(p, s.rootScope) {
		return true
	}
	for _, f := range s.folders {
		if under(p, f) {
			return true
		}
	}
	return false
}

// inScope reports whether findings for p may be published from a's run:
// p is open, under the global scope directories, or under the directory of
// the open sshd_config a is rooted at.
func (s *Server) inScope(a *analysis, p string) bool {
	return s.primary(p) != nil || p == a.rootCanon || s.globalScope(p) || under(p, a.scopeDir)
}

// usable reports whether a's results may be used for canonical path p: the
// run reached p, and, when p is open, read its current buffer.
func (s *Server) usable(a *analysis, p string) bool {
	if a.result == nil || !a.reaches(p) {
		return false
	}
	if d := s.docForCanon(p); d != nil && !a.currentFor(d) {
		return false
	}
	return true
}

func (s *Server) docForCanon(p string) *document {
	if d := s.primary(p); d != nil {
		return d
	}
	if strings.HasPrefix(p, "u:") {
		return s.docs[strings.TrimPrefix(p, "u:")]
	}
	return nil
}

// uriFor maps a canonical path to the URI findings for it are published
// on: the primary URI when open, otherwise the smallest path any analysis
// used for it.
func (s *Server) uriFor(p string) string {
	if d := s.docForCanon(p); d != nil {
		return d.uri
	}
	best := ""
	for _, a := range s.analyses {
		if g, ok := a.files[p]; ok && (best == "" || g < best) {
			best = g
		}
	}
	if best == "" {
		return ""
	}
	return fileURI(best)
}

func severity(sev lint.Severity) protocol.DiagnosticSeverity {
	if sev == lint.Error {
		return protocol.DiagnosticSeverityError
	}
	return protocol.DiagnosticSeverityWarning
}

func tags(code string) protocol.DiagnosticTags {
	switch code {
	case lint.CodeDeprecated, lint.CodeAlias:
		return protocol.NewDiagnosticTags(protocol.DiagnosticTagDeprecated)
	case lint.CodeIgnored, lint.CodeUnsupported, lint.CodeDuplicate:
		return protocol.NewDiagnosticTags(protocol.DiagnosticTagUnnecessary)
	}
	return protocol.DiagnosticTags{}
}

// location converts a lint location from a's run.
func (s *Server) location(a *analysis, l lint.Location) (protocol.Location, bool) {
	idx := a.index[l.File]
	u := s.uriFor(a.canonOf(l.File))
	if idx == nil || u == "" {
		return protocol.Location{}, false
	}
	return protocol.Location{URI: uri.URI(u), Range: idx.rng(l.Range)}, true
}

func (s *Server) diagnostic(a *analysis, f lint.Finding) protocol.Diagnostic {
	d := protocol.Diagnostic{
		Range:    a.index[f.File].rng(f.Range),
		Severity: severity(f.Severity),
		Code:     protocol.String(f.Code),
		Source:   protocol.NewOptional(serverName),
		Message:  protocol.String(f.Message),
		Tags:     tags(f.Code),
	}
	for _, r := range f.Related {
		if loc, ok := s.location(a, r); ok {
			d.RelatedInformation = append(d.RelatedInformation, protocol.DiagnosticRelatedInformation{Location: loc, Message: "first set here"})
		}
	}
	return d
}

// summaries returns the warnings a's run puts on visible files for findings
// in files outside the scope: each out-of-scope file's findings are counted
// on the nearest Include argument, in a file that is open or in scope, that
// leads to it.
func (s *Server) summaries(a *analysis) map[string][]protocol.Diagnostic {
	visible := func(p string) bool { return s.inScope(a, p) }
	byFile := map[string][]lint.Include{}
	for _, inc := range a.result.Includes {
		c := a.canonOf(inc.At.File)
		byFile[c] = append(byFile[c], inc)
	}
	type pair struct {
		at   lint.Location
		file string
	}
	seen := map[pair]bool{}
	out := map[string][]protocol.Diagnostic{}
	for v := range a.files {
		if !visible(v) {
			continue
		}
		for _, inc := range byFile[v] {
			var stack []string
			reached := map[string]bool{}
			for _, p := range inc.Paths {
				if c := a.canonOf(p); a.reaches(c) && !visible(c) && !reached[c] {
					reached[c] = true
					stack = append(stack, c)
				}
			}
			for len(stack) > 0 {
				x := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				for _, sub := range byFile[x] {
					for _, p := range sub.Paths {
						if c := a.canonOf(p); a.reaches(c) && !visible(c) && !reached[c] {
							reached[c] = true
							stack = append(stack, c)
						}
					}
				}
			}
			for x := range reached {
				key := pair{inc.At, x}
				if seen[key] {
					continue
				}
				seen[key] = true
				n := len(dedupFindings(a.findings[x]))
				if n == 0 {
					continue
				}
				out[v] = append(out[v], protocol.Diagnostic{
					Range:    a.index[inc.At.File].rng(inc.At.Range),
					Severity: protocol.DiagnosticSeverityWarning,
					Code:     protocol.String(lint.CodeInclude),
					Source:   protocol.NewOptional(serverName),
					Message:  protocol.String(fmt.Sprintf("%d problems in %s (outside the workspace; open it to see them)", n, a.files[x])),
				})
			}
		}
	}
	return out
}

func dedupFindings(fs []lint.Finding) []lint.Finding {
	type k struct {
		r    [2]int
		code string
		msg  string
	}
	seen := map[k]bool{}
	var out []lint.Finding
	for _, f := range fs {
		key := k{[2]int{f.Range.Start.Offset, f.Range.End.Offset}, f.Code, f.Message}
		if !seen[key] {
			seen[key] = true
			out = append(out, f)
		}
	}
	return out
}

// content computes what is published for canonical path p: the union of
// every usable analysis's findings for p, if p is in that analysis's scope,
// plus its summary warnings on p, deduplicated.
func (s *Server) content(p string) []protocol.Diagnostic {
	var diags []protocol.Diagnostic
	keys := make([]akey, 0, len(s.analyses))
	for k := range s.analyses {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	for _, k := range keys {
		a := s.analyses[k]
		if !s.usable(a, p) || !s.inScope(a, p) {
			continue
		}
		for _, f := range a.findings[p] {
			diags = append(diags, s.diagnostic(a, f))
		}
		diags = append(diags, s.summaries(a)[p]...)
	}
	return dedupDiagnostics(diags)
}

func dedupDiagnostics(diags []protocol.Diagnostic) []protocol.Diagnostic {
	seen := map[string]bool{}
	var out []protocol.Diagnostic
	for _, d := range diags {
		code, _ := d.Code.(protocol.String)
		msg, _ := d.Message.(protocol.String)
		key := fmt.Sprintf("%d:%d-%d:%d|%s|%s", d.Range.Start.Line, d.Range.Start.Character, d.Range.End.Line, d.Range.End.Character, code, msg)
		if !seen[key] {
			seen[key] = true
			out = append(out, d)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Range.Start, out[j].Range.Start
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Character < b.Character
	})
	return out
}

func fingerprint(diags []protocol.Diagnostic) string {
	if diags == nil {
		diags = []protocol.Diagnostic{}
	}
	b, err := protocol.Marshal(diags)
	if err != nil {
		return fmt.Sprintf("error:%v", err)
	}
	return string(b)
}

// recomputePublish works out what every URI should show and hands changed
// content to the sender.
func (s *Server) recomputePublish() {
	candidates := map[string]bool{}
	for _, a := range s.analyses {
		for c := range a.files {
			candidates[c] = true
		}
	}
	for c := range s.byCanon {
		candidates[c] = true
	}
	for _, d := range s.docs {
		if !d.isFile {
			candidates[d.canon] = true
		}
	}
	for c := range s.lastURI {
		candidates[c] = true
	}
	pull := s.pullSupported()
	for c := range candidates {
		u := s.uriFor(c)
		if old := s.lastURI[c]; old != "" && old != u {
			if s.docs[old] == nil || !pull {
				s.publish(old, nil, nil)
			}
			delete(s.lastURI, c)
		}
		if u == "" {
			continue
		}
		s.lastURI[c] = u
		d := s.docForCanon(c)
		if d != nil && (pull || len(d.pending) > 0) {
			continue
		}
		var version *int32
		if d != nil {
			v := d.buf.version
			version = &v
		}
		s.publish(u, s.content(c), version)
	}
}

// publish hands content to the sender when it differs from the last push.
func (s *Server) publish(u string, diags []protocol.Diagnostic, version *int32) {
	fp := fingerprint(diags)
	if prev, ok := s.published[u]; ok && prev == fp {
		return
	}
	if _, ok := s.published[u]; !ok && len(diags) == 0 {
		// Nothing was ever shown there.
		s.published[u] = fp
		return
	}
	s.published[u] = fp
	s.send.push(u, diags, version)
}

type push struct {
	uri     string
	diags   []protocol.Diagnostic
	version *int32
}

// sender writes publishDiagnostics in order, keeping only the latest content
// for each URI.
type sender struct {
	mu      sync.Mutex
	pending map[string]push
	order   []string
	signal  chan struct{}
}

func newSender() *sender {
	return &sender{pending: map[string]push{}, signal: make(chan struct{}, 1)}
}

func (q *sender) push(u string, diags []protocol.Diagnostic, version *int32) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if _, ok := q.pending[u]; !ok {
		q.order = append(q.order, u)
	}
	q.pending[u] = push{u, diags, version}
	select {
	case q.signal <- struct{}{}:
	default:
	}
}

func (q *sender) take() []push {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]push, 0, len(q.order))
	for _, u := range q.order {
		out = append(out, q.pending[u])
	}
	q.order = nil
	q.pending = map[string]push{}
	return out
}

func (s *Server) sender() {
	defer s.crashOnPanic()
	for {
		select {
		case <-s.send.signal:
		case <-s.quit:
			return
		}
		for _, p := range s.send.take() {
			if s.stopped.Load() || s.down.Load() {
				continue
			}
			params := &protocol.PublishDiagnosticsParams{URI: uri.URI(p.uri), Diagnostics: p.diags}
			if params.Diagnostics == nil {
				params.Diagnostics = []protocol.Diagnostic{}
			}
			if p.version != nil {
				params.Version = protocol.NewOptional(*p.version)
			}
			if err := s.client.PublishDiagnostics(context.Background(), params); err != nil && !s.stopped.Load() {
				s.log.Printf("textDocument/publishDiagnostics: %v", err)
			}
		}
	}
}

// pullDiagnostics answers textDocument/diagnostic once no analysis that
// reaches the document is dirty or running.
func (s *Server) pullDiagnostics(ctx context.Context, u string) (any, error) {
	for {
		s.mu.Lock()
		d := s.docs[u]
		if d == nil {
			s.mu.Unlock()
			return fullReport(nil), nil
		}
		busy := false
		for _, k := range append(s.reaching(d.canon), d.key()) {
			if _, dirty := s.dirty[k]; dirty || (s.runActive && s.running == k) {
				busy = true
			}
		}
		if !busy {
			var items []protocol.Diagnostic
			if s.isPrimary(d) {
				items = s.content(d.canon)
			}
			s.mu.Unlock()
			return fullReport(items), nil
		}
		ch := s.changed
		s.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, protocol.ErrRequestCancelled
		}
	}
}

func fullReport(items []protocol.Diagnostic) *protocol.RelatedFullDocumentDiagnosticReport {
	if items == nil {
		items = []protocol.Diagnostic{}
	}
	return &protocol.RelatedFullDocumentDiagnosticReport{
		FullDocumentDiagnosticReport: protocol.FullDocumentDiagnosticReport{Kind: "full", Items: items},
	}
}
