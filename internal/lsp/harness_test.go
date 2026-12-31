package lsp

import (
	"context"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-json-experiment/json/jsontext"
	"go.lsp.dev/jsonrpc2"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"

	"sshd-config/internal/lint"
)

// testClient is an in-process LSP client connected to a Server over a pipe.
type testClient struct {
	t      *testing.T
	s      *Server
	conn   jsonrpc2.Conn
	code   chan int
	pipe   io.Closer
	notify chan struct{}

	mu        sync.Mutex
	diags     map[string][]protocol.Diagnostic
	versions  map[string]int32
	pushes    []string
	messages  []string
	refreshes map[string]int
	documents []string
	// configReply answers workspace/configuration; nil replies null.
	configReply func() jsontext.Value
	// hold, when set, delays replies to refresh and showDocument requests.
	hold chan struct{}
}

type clientOpts struct {
	pull         bool
	utf8         bool
	config       bool
	folders      []string
	initOptions  string
	configReply  func() jsontext.Value
	distro       string
	root         string
	setup        func(s *Server)
	noInitialize bool
}

func newClient(t *testing.T, o clientOpts) *testClient {
	t.Helper()
	opts := Options{Root: o.root, OSRelease: filepath.Join(t.TempDir(), "missing"), Log: log.New(io.Discard, "", 0)}
	if testing.Verbose() {
		opts.Log = log.New(os.Stderr, "server: ", 0)
	}
	if o.distro != "" {
		d, err := lint.LookupDistro(o.distro)
		if err != nil {
			t.Fatal(err)
		}
		opts.Distro = d
	}
	s := New(opts)
	s.debounce = 5 * time.Millisecond
	if o.setup != nil {
		o.setup(s)
	}
	a, b := bufferedPipe()
	c := &testClient{
		t: t, s: s, code: make(chan int, 1), pipe: b, notify: make(chan struct{}, 1),
		diags: map[string][]protocol.Diagnostic{}, versions: map[string]int32{}, refreshes: map[string]int{},
		configReply: o.configReply,
	}
	go func() { c.code <- s.Serve(context.Background(), a) }()
	c.conn = jsonrpc2.NewConn(jsonrpc2.NewStream(b), jsonrpc2.WithCodec(codec{}))
	c.conn.Go(context.Background(), c.handle)
	t.Cleanup(func() {
		b.Close()
		select {
		case <-c.code:
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	if !o.noInitialize {
		c.initialize(o)
	}
	return c
}

func (c *testClient) signal() {
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

func (c *testClient) handle(ctx context.Context, req *jsonrpc2.Request) (any, error) {
	defer c.signal()
	method := strings.Clone(req.Method())
	switch method {
	case "textDocument/publishDiagnostics":
		var p protocol.PublishDiagnosticsParams
		if err := protocol.Unmarshal(req.Params(), &p); err != nil {
			c.t.Errorf("publishDiagnostics: %v", err)
			return nil, nil
		}
		c.mu.Lock()
		c.diags[string(p.URI)] = p.Diagnostics
		if v, ok := p.Version.Get(); ok {
			c.versions[string(p.URI)] = v
		}
		c.pushes = append(c.pushes, string(p.URI))
		c.mu.Unlock()
	case "window/showMessage":
		var p protocol.ShowMessageParams
		_ = protocol.Unmarshal(req.Params(), &p)
		c.mu.Lock()
		c.messages = append(c.messages, p.Message)
		c.mu.Unlock()
	case "workspace/configuration":
		c.mu.Lock()
		reply := c.configReply
		c.mu.Unlock()
		if reply == nil {
			return []jsontext.Value{jsontext.Value("null")}, nil
		}
		return []jsontext.Value{reply()}, nil
	case "workspace/diagnostic/refresh", "workspace/inlayHint/refresh", "workspace/codeLens/refresh", "window/showDocument":
		if method == "window/showDocument" {
			var p protocol.ShowDocumentParams
			_ = protocol.Unmarshal(req.Params(), &p)
			c.mu.Lock()
			c.documents = append(c.documents, string(p.URI))
			c.mu.Unlock()
		}
		c.mu.Lock()
		c.refreshes[method]++
		hold := c.hold
		c.mu.Unlock()
		if hold != nil {
			jsonrpc2.Async(ctx)
			<-hold
		}
		if method == "window/showDocument" {
			return &protocol.ShowDocumentResult{Success: true}, nil
		}
		return nil, nil
	}
	return nil, nil
}

func (c *testClient) initialize(o clientOpts) {
	c.t.Helper()
	t := true
	caps := protocol.ClientCapabilities{
		Workspace: &protocol.WorkspaceClientCapabilities{
			Configuration:    &o.config,
			Diagnostics:      &protocol.DiagnosticWorkspaceClientCapabilities{RefreshSupport: &t},
			InlayHint:        &protocol.InlayHintWorkspaceClientCapabilities{RefreshSupport: &t},
			CodeLens:         &protocol.CodeLensWorkspaceClientCapabilities{RefreshSupport: &t},
			WorkspaceFolders: &t,
		},
		Window:       &protocol.WindowClientCapabilities{ShowDocument: &protocol.ShowDocumentClientCapabilities{Support: true}},
		TextDocument: &protocol.TextDocumentClientCapabilities{},
	}
	if o.pull {
		caps.TextDocument.Diagnostic = &protocol.DiagnosticClientCapabilities{}
	}
	if o.utf8 {
		caps.General = &protocol.GeneralClientCapabilities{PositionEncodings: []protocol.PositionEncodingKind{protocol.PositionEncodingKindUTF8}}
	}
	params := protocol.InitializeParams{Capabilities: caps}
	if o.folders != nil {
		var wf []protocol.WorkspaceFolder
		for _, f := range o.folders {
			wf = append(wf, protocol.WorkspaceFolder{URI: uri.File(f), Name: filepath.Base(f)})
		}
		params.WorkspaceFolders = protocol.NewNullable(wf)
	}
	if o.initOptions != "" {
		params.InitializationOptions = jsontext.Value(o.initOptions)
	}
	var res protocol.InitializeResult
	if err := c.call("initialize", &params, &res); err != nil {
		c.t.Fatal(err)
	}
	c.notifyServer("initialized", &protocol.InitializedParams{})
}

func (c *testClient) call(method string, params, result any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := c.conn.Call(ctx, method, params, result)
	return err
}

func (c *testClient) notifyServer(method string, params any) {
	c.t.Helper()
	if err := c.conn.Notify(context.Background(), method, params); err != nil {
		c.t.Fatalf("%s: %v", method, err)
	}
}

func (c *testClient) open(path, text string) string {
	c.t.Helper()
	u := fileURI(path)
	c.openURI(u, text)
	return u
}

func (c *testClient) openURI(u, text string) {
	c.t.Helper()
	c.notifyServer("textDocument/didOpen", &protocol.DidOpenTextDocumentParams{
		TextDocument: protocol.TextDocumentItem{URI: uri.URI(u), LanguageID: "sshdconfig", Version: 1, Text: text},
	})
}

func (c *testClient) change(u string, version int32, text string) {
	c.t.Helper()
	c.notifyServer("textDocument/didChange", &protocol.DidChangeTextDocumentParams{
		TextDocument:   protocol.VersionedTextDocumentIdentifier{TextDocumentIdentifier: protocol.TextDocumentIdentifier{URI: uri.URI(u)}, Version: version},
		ContentChanges: []protocol.TextDocumentContentChangeEvent{&protocol.TextDocumentContentChangeWholeDocument{Text: text}},
	})
}

func (c *testClient) closeDoc(u string) {
	c.t.Helper()
	c.notifyServer("textDocument/didClose", &protocol.DidCloseTextDocumentParams{TextDocument: protocol.TextDocumentIdentifier{URI: uri.URI(u)}})
}

func (c *testClient) save(u string) {
	c.t.Helper()
	c.notifyServer("textDocument/didSave", &protocol.DidSaveTextDocumentParams{TextDocument: protocol.TextDocumentIdentifier{URI: uri.URI(u)}})
}

// waitFor waits until cond holds, checked under the client lock.
func (c *testClient) waitFor(what string, cond func() bool) {
	c.t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		c.mu.Lock()
		ok := cond()
		c.mu.Unlock()
		if ok {
			return
		}
		select {
		case <-c.notify:
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			c.mu.Lock()
			defer c.mu.Unlock()
			c.t.Fatalf("timed out waiting for %s; diagnostics: %v; messages: %v", what, c.summary(), c.messages)
		}
	}
}

// settle waits until the server has nothing left to run or send.
func (c *testClient) settle() {
	c.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	quiet := 0
	for quiet < 3 {
		if time.Now().After(deadline) {
			c.t.Fatal("server did not settle")
		}
		time.Sleep(15 * time.Millisecond)
		s := c.s
		s.mu.Lock()
		busy := len(s.dirty) > 0 || s.runActive
		s.mu.Unlock()
		s.settings.mu.Lock()
		busy = busy || len(s.settings.items) > 0
		s.settings.mu.Unlock()
		s.send.mu.Lock()
		busy = busy || len(s.send.order) > 0
		s.send.mu.Unlock()
		if busy {
			quiet = 0
		} else {
			quiet++
		}
	}
}

// messagesFor returns the diagnostic messages last pushed for u. The client
// lock must be held.
func (c *testClient) messagesFor(u string) []string {
	var out []string
	for _, d := range c.diags[u] {
		m, _ := d.Message.(protocol.String)
		out = append(out, string(m))
	}
	return out
}

func (c *testClient) summary() map[string][]string {
	out := map[string][]string{}
	for u := range c.diags {
		out[u] = c.messagesFor(u)
	}
	return out
}

// has reports whether u's diagnostics contain a message with each text, and
// nothing else. The client lock must be held.
func (c *testClient) has(u string, want ...string) bool {
	got := c.messagesFor(u)
	if len(got) != len(want) {
		return false
	}
	for i, w := range want {
		if !strings.Contains(got[i], w) {
			return false
		}
	}
	return true
}

func (c *testClient) pull(u string) []string {
	c.t.Helper()
	var raw jsontext.Value
	if err := c.call("textDocument/diagnostic", &protocol.DocumentDiagnosticParams{TextDocument: protocol.TextDocumentIdentifier{URI: uri.URI(u)}}, &raw); err != nil {
		c.t.Fatal(err)
	}
	var rep struct {
		Items []protocol.Diagnostic `json:"items"`
	}
	if err := protocol.Unmarshal(raw, &rep); err != nil {
		c.t.Fatal(err)
	}
	var out []string
	for _, d := range rep.Items {
		m, _ := d.Message.(protocol.String)
		out = append(out, string(m))
	}
	return out
}

// writeFiles writes files under dir and returns dir's canonical path.
func writeFiles(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// tempDir returns a canonical temporary directory, so URIs the server
// derives from glob results match the ones the test builds.
func tempDir(t *testing.T) string {
	t.Helper()
	return lint.CanonicalPath(t.TempDir())
}

func protocolURI(u string) uri.URI { return uri.URI(u) }

// pipeEnd is one direction of a buffered in-memory pipe: writes never
// block, like an OS pipe with room to spare. net.Pipe is unbuffered, which
// deadlocks when both read loops write at once.
type pipeEnd struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
}

func newPipeEnd() *pipeEnd {
	p := &pipeEnd{}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *pipeEnd) write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0, io.ErrClosedPipe
	}
	p.buf = append(p.buf, b...)
	p.cond.Broadcast()
	return len(b), nil
}

func (p *pipeEnd) read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.buf) == 0 && !p.closed {
		p.cond.Wait()
	}
	if len(p.buf) == 0 {
		return 0, io.EOF
	}
	n := copy(b, p.buf)
	p.buf = p.buf[n:]
	return n, nil
}

func (p *pipeEnd) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	p.cond.Broadcast()
}

// duplex is one side of a pair of pipeEnds.
type duplex struct{ in, out *pipeEnd }

func (d duplex) Read(b []byte) (int, error)  { return d.in.read(b) }
func (d duplex) Write(b []byte) (int, error) { return d.out.write(b) }
func (d duplex) Close() error                { d.in.close(); d.out.close(); return nil }

func bufferedPipe() (duplex, duplex) {
	ab, ba := newPipeEnd(), newPipeEnd()
	return duplex{in: ba, out: ab}, duplex{in: ab, out: ba}
}
