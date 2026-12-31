package lsp

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.lsp.dev/jsonrpc2"
	"go.lsp.dev/protocol"
)

func TestShutdownWhileWorkerHeldThenExit(t *testing.T) {
	release := make(chan struct{})
	held := make(chan struct{}, 1)
	dir := tempDir(t)
	c := newClient(t, clientOpts{folders: []string{dir}, setup: func(s *Server) {
		s.beforeAnalyze = func(string) {
			select {
			case held <- struct{}{}:
			default:
			}
			<-release
		}
	}})
	defer close(release)
	c.open(filepath.Join(dir, "sshd_config"), "Port 22\n")
	<-held
	done := make(chan error, 1)
	go func() { done <- c.call("shutdown", nil, nil) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown waited for the worker")
	}
	if err := c.call("textDocument/hover", map[string]any{}, nil); err == nil || !strings.Contains(err.Error(), "shut down") {
		t.Errorf("request after shutdown: %v", err)
	}
	c.notifyServer("exit", nil)
	select {
	case code := <-c.code:
		if code != 0 {
			t.Errorf("exit code %d, want 0", code)
		}
		c.code <- code
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return on exit")
	}
}

func TestEOFWithoutShutdown(t *testing.T) {
	c := newClient(t, clientOpts{})
	c.pipe.Close()
	select {
	case code := <-c.code:
		if code != 1 {
			t.Errorf("exit code %d, want 1", code)
		}
		c.code <- code
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return on EOF")
	}
}

func TestNoRunAfterShutdown(t *testing.T) {
	dir := tempDir(t)
	runs := make(chan string, 10)
	c := newClient(t, clientOpts{folders: []string{dir}, setup: func(s *Server) {
		s.beforeAnalyze = func(k string) { runs <- k }
	}})
	u := c.open(filepath.Join(dir, "sshd_config"), "Port 22\n")
	c.settle()
	for len(runs) > 0 {
		<-runs
	}
	if err := c.call("shutdown", nil, nil); err != nil {
		t.Fatal(err)
	}
	c.change(u, 2, "Port 23\n")
	time.Sleep(100 * time.Millisecond)
	if len(runs) != 0 {
		t.Errorf("a run started after shutdown")
	}
}

func TestRequestBeforeInitialize(t *testing.T) {
	c := newClient(t, clientOpts{noInitialize: true})
	err := c.call("textDocument/hover", map[string]any{}, nil)
	var rpcErr *jsonrpc2.Error
	if err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Errorf("got %v (%T)", err, rpcErr)
	}
}

func TestSlowClientDoesNotStall(t *testing.T) {
	dir := writeFiles(t, tempDir(t), map[string]string{"a.conf": "Port 22\n"})
	c := newClient(t, clientOpts{folders: []string{dir}, pull: true, setup: func(s *Server) {
		s.requestTimeout = time.Hour
	}})
	hold := make(chan struct{})
	c.mu.Lock()
	c.hold = hold
	c.mu.Unlock()
	defer close(hold)
	root := c.open(filepath.Join(dir, "sshd_config"), "Include a.conf\n")
	c.pull(root)
	c.waitFor("a held refresh", func() bool { return c.refreshes["workspace/diagnostic/refresh"] > 0 })
	c.change(root, 2, "NotAKeyword x\n")
	if got := c.pull(root); len(got) != 1 {
		t.Errorf("pull while refreshes are held: %v", got)
	}
	c.change(root, 3, "Port 22\n")
	if got := c.pull(root); len(got) != 0 {
		t.Errorf("pull while refreshes are held: %v", got)
	}
}

func TestPullCancel(t *testing.T) {
	dir := tempDir(t)
	release := make(chan struct{})
	c := newClient(t, clientOpts{folders: []string{dir}, pull: true, setup: func(s *Server) {
		s.beforeAnalyze = func(string) { <-release }
	}})
	defer close(release)
	u := c.open(filepath.Join(dir, "sshd_config"), "Port 22\n")
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := c.conn.Call(ctx, "textDocument/diagnostic", &protocol.DocumentDiagnosticParams{TextDocument: protocol.TextDocumentIdentifier{URI: protocolURI(u)}}, nil)
		errc <- err
	}()
	time.Sleep(50 * time.Millisecond)
	// Send $/cancelRequest for the first call id the client used after
	// initialize (ids are assigned in order).
	c.s.inflightMu.Lock()
	var keys []string
	for k := range c.s.inflight {
		keys = append(keys, k)
	}
	c.s.inflightMu.Unlock()
	if len(keys) != 1 {
		t.Fatalf("inflight %v", keys)
	}
	var n int64
	fmt.Sscan(strings.Trim(keys[0], "#"), &n)
	c.notifyServer("$/cancelRequest", map[string]any{"id": n})
	time.Sleep(50 * time.Millisecond)
	c.s.inflightMu.Lock()
	left := len(c.s.inflight)
	c.s.inflightMu.Unlock()
	if left != 0 {
		t.Errorf("pull request still waiting after cancel")
	}
	cancel()
	<-errc
}

func TestSenderKeepsLatest(t *testing.T) {
	q := newSender()
	q.push("a", nil, nil)
	q.push("b", nil, nil)
	q.push("a", []protocol.Diagnostic{{}}, nil)
	got := q.take()
	if len(got) != 2 || got[0].uri != "a" || len(got[0].diags) != 1 || got[1].uri != "b" {
		t.Errorf("got %+v", got)
	}
}

func TestEditReachedByTwoEntryPoints(t *testing.T) {
	dir := writeFiles(t, tempDir(t), map[string]string{"common.conf": "Port 22\n"})
	release := make(chan struct{})
	var holdB bool
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04", setup: func(s *Server) {
		s.beforeAnalyze = func(k string) {
			s.mu.Lock()
			h := holdB
			s.mu.Unlock()
			if h && strings.Contains(k, string(filepath.Separator)+"b"+string(filepath.Separator)) {
				<-release
			}
		}
	}})
	writeFiles(t, dir, map[string]string{"a/sshd_config": "", "b/sshd_config": ""})
	c.open(filepath.Join(dir, "a", "sshd_config"), "Include "+filepath.Join(dir, "common.conf")+"\n")
	c.open(filepath.Join(dir, "b", "sshd_config"), "Include "+filepath.Join(dir, "common.conf")+"\n")
	common := c.open(filepath.Join(dir, "common.conf"), "Port 22\n")
	c.settle()
	c.s.mu.Lock()
	holdB = true
	c.s.mu.Unlock()
	c.mu.Lock()
	start := len(c.pushes)
	c.mu.Unlock()
	c.change(common, 2, "NotAKeyword x\n")
	time.Sleep(200 * time.Millisecond)
	c.mu.Lock()
	for _, u := range c.pushes[start:] {
		if u == common {
			t.Errorf("pushed before every reaching analysis finished")
		}
	}
	c.mu.Unlock()
	c.s.mu.Lock()
	holdB = false
	c.s.mu.Unlock()
	close(release)
	c.waitFor("push after both", func() bool { return c.has(common, "unknown keyword") })
}

func TestPositions(t *testing.T) {
	src := []byte("# é😀\r\nPort 22\rX y\nZ")
	for _, utf8 := range []bool{false, true} {
		x := newLineIndex(src, utf8)
		end := bytes.IndexByte(src, '\r')
		p := x.position(end)
		want := uint32(5) // "#", " ", "é" and a surrogate pair
		if utf8 {
			want = uint32(end)
		}
		if p.Line != 0 || p.Character != want {
			t.Errorf("utf8=%v end of line 0: %+v", utf8, p)
		}
		if got := x.offset(p); got != end {
			t.Errorf("utf8=%v round trip %d != %d", utf8, got, end)
		}
		port := bytes.Index(src, []byte("Port"))
		if p := x.position(port); p.Line != 1 || p.Character != 0 {
			t.Errorf("Port at %+v", p)
		}
		xy := bytes.Index(src, []byte("X y"))
		if p := x.position(xy); p.Line != 2 || p.Character != 0 {
			t.Errorf("lone \\r: X at %+v", p)
		}
		z := bytes.LastIndexByte(src, 'Z')
		if p := x.position(z); p.Line != 3 {
			t.Errorf("Z at %+v", p)
		}
		if got := x.offset(protocol.Position{Line: 1, Character: 99}); got != bytes.Index(src, []byte("\rX")) {
			t.Errorf("clamp: %d", got)
		}
	}
}

// TestPanicExits runs the server in a subprocess whose hover handler panics.
func TestPanicExits(t *testing.T) {
	if os.Getenv("SSHD_CONFIG_LSP_PANIC_HELPER") == "1" {
		s := New(Options{Log: log.New(os.Stderr, "", 0), OSRelease: "/nonexistent"})
		s.panicOn = "textDocument/hover"
		os.Exit(s.Serve(context.Background(), stdioConn{}))
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestPanicExits$")
	cmd.Env = append(os.Environ(), "SSHD_CONFIG_LSP_PANIC_HELPER=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, bufio.NewReader(stdout))
	write := func(body string) {
		fmt.Fprintf(stdin, "Content-Length: %d\r\n\r\n%s", len(body), body)
	}
	write(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{}}}`)
	write(`{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///x"},"position":{"line":0,"character":0}}}`)
	err = cmd.Wait()
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 2 {
		t.Fatalf("exit: %v; stderr: %s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "test panic in textDocument/hover") {
		t.Errorf("stderr: %s", stderr.String())
	}
}

type stdioConn struct{}

func (stdioConn) Read(p []byte) (int, error)  { return os.Stdin.Read(p) }
func (stdioConn) Write(p []byte) (int, error) { return os.Stdout.Write(p) }
func (stdioConn) Close() error                { return nil }
