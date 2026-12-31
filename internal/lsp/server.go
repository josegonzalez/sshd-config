// Package lsp serves sshd_config files over the Language Server Protocol.
package lsp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-json-experiment/json/jsontext"
	"go.lsp.dev/jsonrpc2"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"

	"sshd-config/internal/lint"
)

const (
	serverName = "sshd-config"
	// maxFileBytes caps included files read from disk.
	maxFileBytes = 1 << 20
	// openLocationCommand opens a location with window/showDocument.
	openLocationCommand = "sshd-config.openLocation"
)

// Options configures a Server.
type Options struct {
	// Distro is the --distro flag; nil leaves it to the client setting and
	// detection.
	Distro *lint.Distro
	// Root is the --root flag, made absolute.
	Root string
	// OSRelease is the os-release file used for detection.
	OSRelease string
	// Log receives everything the server logs; it must not be stdout.
	Log *log.Logger
}

// Server is a language server for sshd_config files. Create one with New
// and run it with Serve.
type Server struct {
	flagDistro *lint.Distro
	flagRoot   string
	// rootScope is the canonical --root directory, or "".
	rootScope string
	detected  *lint.Distro
	log       *log.Logger

	// debounce is how long the worker waits after the last trigger.
	debounce time.Duration
	// requestTimeout bounds every server-to-client request.
	requestTimeout time.Duration
	// beforeAnalyze, when set by tests, runs before each analysis.
	beforeAnalyze func(key string)
	// panicOn, when set by tests, makes the handler for that method panic.
	panicOn string

	conn    jsonrpc2.Conn
	client  protocol.Client
	quit    chan struct{}
	stopped atomic.Bool
	down    atomic.Bool

	exitOnce sync.Once
	exitCh   chan struct{}
	readOnce sync.Once
	readErr  chan struct{}

	wake     chan struct{}
	settings *settingsQueue
	// inflight cancels pull requests by id. Contexts are never derived from
	// the library's pooled request contexts, which are recycled when the
	// handler returns.
	inflightMu sync.Mutex
	inflight   map[string]context.CancelFunc
	send       *sender

	mu          sync.Mutex
	initialized bool
	shutdown    bool
	utf8        bool
	clientCaps  protocol.ClientCapabilities
	docs        map[string]*document
	byCanon     map[string][]*document
	seq         uint64
	analyses    map[akey]*analysis
	dirty       map[akey]uint64
	counter     uint64
	running     akey
	runActive   bool
	runCancel   context.CancelFunc
	lastTrigger time.Time
	gen         uint64
	cfg         config
	folders     []string
	changed     chan struct{}
	published   map[string]string
	lastURI     map[string]string
	refresh     bool
}

// New returns a server.
func New(opts Options) *Server {
	s := &Server{
		flagDistro:     opts.Distro,
		flagRoot:       opts.Root,
		log:            opts.Log,
		debounce:       150 * time.Millisecond,
		requestTimeout: 5 * time.Second,
		quit:           make(chan struct{}),
		exitCh:         make(chan struct{}),
		readErr:        make(chan struct{}),
		wake:           make(chan struct{}, 1),
		docs:           map[string]*document{},
		byCanon:        map[string][]*document{},
		analyses:       map[akey]*analysis{},
		dirty:          map[akey]uint64{},
		changed:        make(chan struct{}),
		inflight:       map[string]context.CancelFunc{},
		published:      map[string]string{},
		lastURI:        map[string]string{},
	}
	if s.log == nil {
		s.log = log.New(os.Stderr, "", log.LstdFlags)
	}
	osRelease := opts.OSRelease
	if osRelease == "" {
		osRelease = "/etc/os-release"
	}
	s.detected = lint.DetectDistro(osRelease)
	if s.flagRoot != "" {
		s.rootScope = lint.CanonicalPath(s.flagRoot)
	}
	s.cfg = s.resolveDefaults()
	s.settings = newSettingsQueue()
	s.send = newSender()
	return s
}

// crashOnPanic logs a panic with its stack and exits with status 2. It is
// deferred at the top of every handler and goroutine, so no half-applied
// state is ever served.
func (s *Server) crashOnPanic() {
	if r := recover(); r != nil {
		s.log.Printf("panic: %v\n%s", r, debug.Stack())
		os.Exit(2)
	}
}

// watchedConn notices the first read error, end of input included.
type watchedConn struct {
	io.ReadWriteCloser
	onErr func()
}

func (w *watchedConn) Read(p []byte) (int, error) {
	n, err := w.ReadWriteCloser.Read(p)
	if err != nil {
		w.onErr()
	}
	return n, err
}

// Serve runs the server on rwc until the client sends exit or input ends,
// and returns the process exit code: 0 if shutdown was received first,
// otherwise 1. It doesn't wait for work still in progress.
func (s *Server) Serve(ctx context.Context, rwc io.ReadWriteCloser) int {
	wc := &watchedConn{ReadWriteCloser: rwc, onErr: func() { s.readOnce.Do(func() { close(s.readErr) }) }}
	s.conn = jsonrpc2.NewConn(jsonrpc2.NewStream(wc), jsonrpc2.WithCodec(codec{}))
	s.client = protocol.ClientDispatcher(s.conn)
	go s.worker()
	go s.sender()
	go s.settingsLoop()
	s.conn.Go(ctx, s.handle)

	select {
	case <-s.exitCh:
	case <-s.readErr:
	case <-ctx.Done():
	}
	s.stopped.Store(true)
	close(s.quit)
	go rwc.Close()
	if s.down.Load() {
		return 0
	}
	return 1
}

// codec marshals payloads with the protocol package's union-aware encoder.
type codec struct{}

func (codec) Marshal(v any) ([]byte, error) {
	switch m := v.(type) {
	case jsonrpc2.RawMessage:
		if m == nil {
			return []byte("null"), nil
		}
		return m, nil
	case *jsonrpc2.RawMessage:
		if m == nil || *m == nil {
			return []byte("null"), nil
		}
		return *m, nil
	}
	return protocol.Marshal(v)
}

func (codec) Unmarshal(data []byte, v any) error {
	if p, ok := v.(*jsonrpc2.RawMessage); ok {
		*p = append(jsonrpc2.RawMessage(nil), data...)
		return nil
	}
	return protocol.Unmarshal(data, v)
}

var errServerNotInitialized = jsonrpc2.NewError(-32002, "server not initialized")

// handle dispatches one message. Notifications always return nil, since an
// error from a notification handler would end the connection.
func (s *Server) handle(ctx context.Context, req *jsonrpc2.Request) (any, error) {
	defer s.crashOnPanic()
	method := req.Method()
	if s.panicOn != "" && method == s.panicOn {
		panic("test panic in " + method)
	}
	switch method {
	case "exit":
		s.exitOnce.Do(func() { close(s.exitCh) })
		return nil, nil
	case "$/cancelRequest":
		s.cancelRequest(req.Params())
		return nil, nil
	}

	s.mu.Lock()
	down, initialized := s.shutdown, s.initialized
	s.mu.Unlock()
	if down {
		if req.IsCall() {
			return nil, jsonrpc2.NewError(jsonrpc2.InvalidRequest, "server is shut down")
		}
		return nil, nil
	}
	if !initialized && method != "initialize" {
		if req.IsCall() {
			return nil, errServerNotInitialized
		}
		return nil, nil
	}

	result, err := s.dispatch(ctx, req)
	if !req.IsCall() {
		if err != nil {
			s.log.Printf("%s: %v", method, err)
		}
		s.flushRefresh()
		return nil, nil
	}
	s.flushRefresh()
	return result, err
}

func (s *Server) cancelRequest(params jsonrpc2.RawMessage) {
	var p struct {
		ID jsontext.Value `json:"id"`
	}
	if err := protocol.Unmarshal(params, &p); err != nil {
		return
	}
	var id jsonrpc2.ID
	var n int64
	var str string
	if err := protocol.Unmarshal(p.ID, &n); err == nil {
		id = jsonrpc2.NewNumberID(n)
	} else if err := protocol.Unmarshal(p.ID, &str); err == nil {
		id = jsonrpc2.NewStringID(str)
	} else {
		return
	}
	s.inflightMu.Lock()
	cancel := s.inflight[fmt.Sprint(id)]
	s.inflightMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// cancellable returns a context for a request that $/cancelRequest can
// cancel, and the function that releases it.
func (s *Server) cancellable(req *jsonrpc2.Request) (context.Context, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	key := fmt.Sprint(req.ID())
	s.inflightMu.Lock()
	s.inflight[key] = cancel
	s.inflightMu.Unlock()
	return ctx, func() {
		s.inflightMu.Lock()
		delete(s.inflight, key)
		s.inflightMu.Unlock()
		cancel()
	}
}

func decode[T any](req *jsonrpc2.Request) (*T, error) {
	var v T
	if err := protocol.Unmarshal(req.Params(), &v); err != nil {
		return nil, jsonrpc2.Errorf(jsonrpc2.InvalidParams, "%v", err)
	}
	return &v, nil
}

func (s *Server) dispatch(ctx context.Context, req *jsonrpc2.Request) (any, error) {
	switch req.Method() {
	case "initialize":
		p, err := decode[protocol.InitializeParams](req)
		if err != nil {
			return nil, err
		}
		return s.initialize(p)
	case "initialized":
		s.settings.push(settingsItem{kind: itemInitialized})
		return nil, nil
	case "shutdown":
		s.mu.Lock()
		defer s.mu.Unlock()
		s.shutdown = true
		s.down.Store(true)
		if s.runActive && s.runCancel != nil {
			s.runCancel()
		}
		return nil, nil
	case "textDocument/didOpen":
		p, err := decode[protocol.DidOpenTextDocumentParams](req)
		if err != nil {
			return nil, err
		}
		s.didOpen(p)
		return nil, nil
	case "textDocument/didChange":
		p, err := decode[protocol.DidChangeTextDocumentParams](req)
		if err != nil {
			return nil, err
		}
		s.didChange(p)
		return nil, nil
	case "textDocument/didSave":
		p, err := decode[protocol.DidSaveTextDocumentParams](req)
		if err != nil {
			return nil, err
		}
		s.didSave(p)
		return nil, nil
	case "textDocument/didClose":
		p, err := decode[protocol.DidCloseTextDocumentParams](req)
		if err != nil {
			return nil, err
		}
		s.didClose(p)
		return nil, nil
	case "workspace/didChangeConfiguration":
		p, err := decode[protocol.DidChangeConfigurationParams](req)
		if err != nil {
			return nil, err
		}
		s.settings.push(settingsItem{kind: itemConfig, raw: append(jsontext.Value(nil), p.Settings...)})
		return nil, nil
	case "workspace/didChangeWorkspaceFolders":
		p, err := decode[protocol.DidChangeWorkspaceFoldersParams](req)
		if err != nil {
			return nil, err
		}
		s.settings.push(settingsItem{kind: itemFolders, added: folderPaths(p.Event.Added), removed: folderPaths(p.Event.Removed)})
		return nil, nil
	case "textDocument/diagnostic":
		p, err := decode[protocol.DocumentDiagnosticParams](req)
		if err != nil {
			return nil, err
		}
		pctx, done := s.cancellable(req)
		defer done()
		jsonrpc2.Async(ctx)
		return s.pullDiagnostics(pctx, string(p.TextDocument.URI))
	}
	if r, ok, err := s.dispatchFeature(ctx, req); ok {
		return r, err
	}
	if req.IsCall() {
		return nil, jsonrpc2.ErrMethodNotFound
	}
	return nil, nil
}

func folderPaths(folders []protocol.WorkspaceFolder) []string {
	var out []string
	for _, f := range folders {
		if f.URI.IsFile() {
			out = append(out, f.URI.FsPath())
		}
	}
	return out
}

func (s *Server) initialize(p *protocol.InitializeParams) (*protocol.InitializeResult, error) {
	var folders []string
	if wf, ok := p.WorkspaceFolders.Get(); ok {
		folders = folderPaths(wf)
	} else if p.RootURI != nil && p.RootURI.IsFile() {
		folders = []string{p.RootURI.FsPath()}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.clientCaps = p.Capabilities
	if g := p.Capabilities.General; g != nil {
		for _, e := range g.PositionEncodings {
			if e == protocol.PositionEncodingKindUTF8 {
				s.utf8 = true
			}
		}
	}
	s.initialized = true
	s.settings.push(settingsItem{kind: itemStart, raw: append(jsontext.Value(nil), p.InitializationOptions...), folders: folders})

	return &protocol.InitializeResult{
		Capabilities: s.capabilities(),
		ServerInfo:   protocol.ServerInfo{Name: serverName},
	}, nil
}

func (s *Server) capabilities() protocol.ServerCapabilities {
	t := true
	inc := protocol.TextDocumentSyncKindIncremental
	enc := protocol.PositionEncodingKindUTF16
	if s.utf8 {
		enc = protocol.PositionEncodingKindUTF8
	}
	caps := protocol.ServerCapabilities{
		PositionEncoding: enc,
		TextDocumentSync: &protocol.TextDocumentSyncOptions{
			OpenClose: &t,
			Change:    &inc,
			Save:      &protocol.SaveOptions{IncludeText: new(bool)},
		},
		DiagnosticProvider: &protocol.DiagnosticOptions{Identifier: new(serverName), InterFileDependencies: true},
		Workspace: &protocol.WorkspaceOptions{
			WorkspaceFolders: &protocol.WorkspaceFoldersServerCapabilities{
				Supported:           &t,
				ChangeNotifications: protocol.Boolean(true),
			},
		},
	}
	s.featureCapabilities(&caps)
	return caps
}

// pullSupported reports whether the client pulls diagnostics.
func (s *Server) pullSupported() bool {
	td := s.clientCaps.TextDocument
	return td != nil && td.Diagnostic != nil
}

func (s *Server) diagnosticRefreshSupported() bool {
	w := s.clientCaps.Workspace
	return w != nil && w.Diagnostics != nil && w.Diagnostics.RefreshSupport != nil && *w.Diagnostics.RefreshSupport
}

func (s *Server) configurationSupported() bool {
	w := s.clientCaps.Workspace
	return w != nil && w.Configuration != nil && *w.Configuration
}

// request sends a server-to-client request from its own goroutine, waits at
// most requestTimeout and ignores the reply.
func (s *Server) request(name string, call func(ctx context.Context) error) {
	go func() {
		defer s.crashOnPanic()
		if s.stopped.Load() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), s.requestTimeout)
		defer cancel()
		if err := call(ctx); err != nil && !s.stopped.Load() && !errors.Is(err, context.DeadlineExceeded) {
			s.log.Printf("%s: %v", name, err)
		}
	}()
}

// flushRefresh sends the refresh requests an accepted run or a removal
// called for.
func (s *Server) flushRefresh() {
	s.mu.Lock()
	refresh := s.refresh
	s.refresh = false
	diag := refresh && s.diagnosticRefreshSupported()
	s.mu.Unlock()
	if !refresh || s.down.Load() {
		return
	}
	if diag {
		s.request("workspace/diagnostic/refresh", s.client.DiagnosticRefresh)
	}
	s.featureRefresh()
}

// showMessage sends a warning to the user.
func (s *Server) showMessage(msg string) {
	if s.stopped.Load() || s.down.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.requestTimeout)
	defer cancel()
	if err := s.client.ShowMessage(ctx, &protocol.ShowMessageParams{Type: protocol.MessageTypeWarning, Message: msg}); err != nil && !s.stopped.Load() {
		s.log.Printf("window/showMessage: %v", err)
	}
}

func fileURI(path string) string { return string(uri.File(path)) }

