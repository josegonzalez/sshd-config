package lsp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-json-experiment/json/jsontext"
)

func TestDiagnosticsForIncludes(t *testing.T) {
	dir := writeFiles(t, tempDir(t), map[string]string{"a.conf": "NotAKeyword x\n"})
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04"})
	root := c.open(filepath.Join(dir, "sshd_config"), "Include a.conf\nPasswordAuthentication maybe\n")
	inc := fileURI(filepath.Join(dir, "a.conf"))
	c.waitFor("diagnostics for both files", func() bool {
		return c.has(root, "expected one of yes, no") && c.has(inc, `unknown keyword "NotAKeyword"`)
	})
}

func TestMatchConfKeepsMatchContext(t *testing.T) {
	for _, order := range []string{"match-first", "sshd-first"} {
		t.Run(order, func(t *testing.T) {
			dir := writeFiles(t, tempDir(t), map[string]string{
				"match.conf":  "Port 22\n",
				"sshd_config": "Match User backup\n  Include match.conf\n",
			})
			c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04"})
			matchPath := filepath.Join(dir, "match.conf")
			var m string
			if order == "match-first" {
				m = c.open(matchPath, "Port 22\n")
				c.settle()
				c.mu.Lock()
				if msgs := c.messagesFor(m); len(msgs) != 0 {
					t.Errorf("standalone match.conf should be clean: %v", msgs)
				}
				c.mu.Unlock()
			}
			c.open(filepath.Join(dir, "sshd_config"), "Match User backup\n  Include match.conf\n")
			if order == "sshd-first" {
				c.settle()
				m = c.open(matchPath, "Port 22\n")
			}
			c.waitFor("in-Match error on match.conf", func() bool {
				return c.has(m, "Port is not allowed inside a Match block")
			})
		})
	}
}

func TestStandaloneDocument(t *testing.T) {
	dir := tempDir(t)
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04"})
	u := c.open(filepath.Join(dir, "match.conf"), "Port 22\nNotAKeyword x\n")
	c.waitFor("standalone findings", func() bool { return c.has(u, "unknown keyword") })
}

func TestUnionOfTwoEntryPoints(t *testing.T) {
	dir := writeFiles(t, tempDir(t), map[string]string{
		"common.conf":   "Port 22\nNotAKeyword x\n",
		"a/sshd_config": "Include ../common.conf\n",
		"b/sshd_config": "Match User x\n  Include ../common.conf\n",
	})
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04"})
	c.open(filepath.Join(dir, "a", "sshd_config"), "Include ../common.conf\n")
	c.open(filepath.Join(dir, "b", "sshd_config"), "Match User x\n  Include ../common.conf\n")
	common := fileURI(filepath.Join(dir, "a", "..", "common.conf"))
	common = fileURI(filepath.Clean(filepath.Join(dir, "a", "../common.conf")))
	c.settle()
	c.mu.Lock()
	defer c.mu.Unlock()
	// The common file is reached through two different glob paths; it is
	// published on the smallest one.
	var u string
	for k := range c.diags {
		if strings.HasSuffix(k, "common.conf") && len(c.diags[k]) > 0 {
			u = k
		}
	}
	if u == "" {
		t.Fatalf("no diagnostics for common.conf: %v (%s)", c.summary(), common)
	}
	if !c.has(u, "Port is not allowed inside a Match block", `unknown keyword "NotAKeyword"`) {
		t.Errorf("want the deduplicated union, got %v", c.messagesFor(u))
	}
}

func TestCloseIncludedRestoresDisk(t *testing.T) {
	for _, pull := range []bool{false, true} {
		name := "push"
		if pull {
			name = "pull"
		}
		t.Run(name, func(t *testing.T) {
			dir := writeFiles(t, tempDir(t), map[string]string{"a.conf": "NotAKeyword x\n"})
			c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04", pull: pull})
			root := c.open(filepath.Join(dir, "sshd_config"), "Include a.conf\n")
			inc := c.open(filepath.Join(dir, "a.conf"), "NotAKeyword x\n")
			c.change(inc, 2, "Port 22\n")
			if pull {
				if got := c.pull(inc); len(got) != 0 {
					t.Errorf("pull after edit: %v", got)
				}
			}
			c.closeDoc(inc)
			c.waitFor("on-disk findings after close", func() bool { return c.has(inc, "unknown keyword") })
			_ = root
		})
	}
}

func TestPullWaitsForPendingEdit(t *testing.T) {
	dir := tempDir(t)
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04", pull: true})
	u := c.open(filepath.Join(dir, "sshd_config"), "Port 22\n")
	if got := c.pull(u); len(got) != 0 {
		t.Fatalf("first pull: %v", got)
	}
	c.change(u, 2, "NotAKeyword x\n")
	if got := c.pull(u); len(got) != 1 || !strings.Contains(got[0], "unknown keyword") {
		t.Fatalf("pull after edit: %v", got)
	}
}

func TestPullRefreshAfterIncludedEdit(t *testing.T) {
	dir := writeFiles(t, tempDir(t), map[string]string{"a.conf": "Port 22\n"})
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04", pull: true})
	c.open(filepath.Join(dir, "sshd_config"), "Include a.conf\n")
	inc := c.open(filepath.Join(dir, "a.conf"), "Port 22\n")
	c.settle()
	c.mu.Lock()
	before := c.refreshes["workspace/diagnostic/refresh"]
	c.mu.Unlock()
	c.change(inc, 2, "NotAKeyword x\n")
	c.waitFor("diagnostic refresh", func() bool { return c.refreshes["workspace/diagnostic/refresh"] > before })
	if got := c.pull(inc); len(got) != 1 {
		t.Errorf("pull: %v", got)
	}
}

func TestHeldRunIsDiscarded(t *testing.T) {
	dir := writeFiles(t, tempDir(t), map[string]string{"a.conf": "Port 22\n"})
	release := make(chan struct{})
	held := make(chan struct{}, 10)
	var hold bool
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04", setup: func(s *Server) {
		s.beforeAnalyze = func(key string) {
			s.mu.Lock()
			h := hold
			s.mu.Unlock()
			if h && strings.HasSuffix(key, "sshd_config") {
				held <- struct{}{}
				<-release
			}
		}
	}})
	inc := c.open(filepath.Join(dir, "a.conf"), "Port 22\n")
	root := c.open(filepath.Join(dir, "sshd_config"), "Include a.conf\n")
	c.settle()
	c.s.mu.Lock()
	hold = true
	c.s.mu.Unlock()
	c.change(root, 2, "Include a.conf\n# edit\n")
	<-held
	// Edit the included file while the entry point's run is held.
	c.change(inc, 2, "NotAKeyword x\n")
	c.s.mu.Lock()
	hold = false
	c.s.mu.Unlock()
	close(release)
	c.waitFor("findings from the newer buffer", func() bool { return c.has(inc, "unknown keyword") })
}

func TestScopeSummaryForOutsideFiles(t *testing.T) {
	repo := tempDir(t)
	outside := writeFiles(t, tempDir(t), map[string]string{
		"a.conf": "Include " + "b.conf\nSecretLineKeyword x\n",
		"b.conf": "AnotherSecret y\n",
	})
	// b.conf is included relative to the root's directory, so write it
	// there with an absolute include instead.
	writeFiles(t, outside, map[string]string{"a.conf": "Include " + filepath.Join(outside, "b.conf") + "\nSecretLineKeyword x\n"})
	c := newClient(t, clientOpts{folders: []string{repo}, distro: "ubuntu-24.04"})
	root := c.open(filepath.Join(repo, "sshd_config"), "Include "+filepath.Join(outside, "a.conf")+"\n")
	c.waitFor("summary warnings", func() bool { return len(c.diags[root]) == 2 })
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.messagesFor(root) {
		if !strings.Contains(m, "outside the workspace") || strings.Contains(m, "Secret") {
			t.Errorf("unexpected message %q", m)
		}
	}
	for u, d := range c.diags {
		if strings.HasPrefix(u, fileURI(outside)) && len(d) > 0 {
			t.Errorf("published findings for outside file %s", u)
		}
	}
}

func TestScopeKeysThroughSymlink(t *testing.T) {
	repo := tempDir(t)
	home := writeFiles(t, tempDir(t), map[string]string{".ssh/id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\n"})
	if err := os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(repo, "keys")); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, clientOpts{folders: []string{repo}, distro: "ubuntu-24.04"})
	root := c.open(filepath.Join(repo, "sshd_config"), "Include keys/id_*\n")
	c.waitFor("summary for the key", func() bool { return len(c.diags[root]) == 1 })
	c.mu.Lock()
	defer c.mu.Unlock()
	if m := c.messagesFor(root)[0]; strings.Contains(m, "BEGIN") || !strings.Contains(m, "outside the workspace") {
		t.Errorf("message %q", m)
	}
	for u, d := range c.diags {
		if strings.Contains(u, "id_ed25519") && len(d) > 0 {
			t.Errorf("key findings published on %s", u)
		}
	}
}

func TestScopeOpenSSHDConfigWithoutWorkspace(t *testing.T) {
	dir := writeFiles(t, tempDir(t), map[string]string{"sshd_config.d/a.conf": "NotAKeyword x\n"})
	c := newClient(t, clientOpts{distro: "ubuntu-24.04"})
	root := c.open(filepath.Join(dir, "sshd_config"), "Include sshd_config.d/*.conf\n")
	inc := fileURI(filepath.Join(dir, "sshd_config.d", "a.conf"))
	c.waitFor("drop-in findings", func() bool { return c.has(inc, "unknown keyword") })
	c.closeDoc(root)
	c.waitFor("drop-in findings cleared", func() bool { return len(c.diags[inc]) == 0 })
}

func TestOpenSSHDConfigDoesNotWidenOtherAnalyses(t *testing.T) {
	repo := tempDir(t)
	home := writeFiles(t, tempDir(t), map[string]string{"id_test": "-----BEGIN KEY-----\n", "sshd_config": "Port 22\n"})
	c := newClient(t, clientOpts{folders: []string{repo}, distro: "ubuntu-24.04"})
	root := c.open(filepath.Join(repo, "sshd_config"), "Include "+filepath.Join(home, "id_*")+"\n")
	c.open(filepath.Join(home, "sshd_config"), "Port 22\n")
	c.waitFor("summary for the key", func() bool { return len(c.diags[root]) == 1 })
	c.settle()
	c.mu.Lock()
	defer c.mu.Unlock()
	if d := c.diags[fileURI(filepath.Join(home, "id_test"))]; len(d) > 0 {
		t.Errorf("key findings published: %v", c.messagesFor(fileURI(filepath.Join(home, "id_test"))))
	}
}

func TestSymlinkPrimaryURI(t *testing.T) {
	dir := writeFiles(t, tempDir(t), map[string]string{"real.conf": "Port 22\n"})
	if err := os.Symlink("real.conf", filepath.Join(dir, "link.conf")); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04"})
	link := c.open(filepath.Join(dir, "link.conf"), "NotAKeyword x\n")
	real := c.open(filepath.Join(dir, "real.conf"), "OtherKeyword y\nPort 22\n")
	c.waitFor("diagnostics on the link", func() bool { return c.has(link, `"NotAKeyword"`) })
	c.change(real, 2, "Third z\n")
	c.settle()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.diags[real]) != 0 {
		t.Errorf("second URI got diagnostics: %v", c.messagesFor(real))
	}
	if !c.has(link, `"NotAKeyword"`) {
		t.Errorf("link diagnostics changed: %v", c.messagesFor(link))
	}
}

func TestUntitledDocument(t *testing.T) {
	c := newClient(t, clientOpts{distro: "ubuntu-24.04"})
	u := "untitled:Untitled-1"
	c.openURI(u, "X11Forwarding no\nX11Forwarding yes\nInclude rel.conf\n")
	c.waitFor("untitled findings", func() bool {
		return c.has(u, "already set", "relative path with no base directory")
	})
}

func TestOpeningReachedFileDoesNotPushEmpty(t *testing.T) {
	dir := writeFiles(t, tempDir(t), map[string]string{"a.conf": "NotAKeyword x\n"})
	c := newClient(t, clientOpts{folders: []string{dir}, distro: "ubuntu-24.04"})
	c.open(filepath.Join(dir, "sshd_config"), "Include a.conf\n")
	inc := fileURI(filepath.Join(dir, "a.conf"))
	c.waitFor("on-disk finding", func() bool { return c.has(inc, "unknown keyword") })
	c.mu.Lock()
	start := len(c.pushes)
	c.mu.Unlock()
	c.open(filepath.Join(dir, "a.conf"), "NotAKeyword x\n")
	c.settle()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, u := range c.pushes[start:] {
		if u == inc && len(c.diags[inc]) == 0 {
			t.Error("pushed an empty list on open")
		}
	}
	if !c.has(inc, "unknown keyword") {
		t.Errorf("got %v", c.messagesFor(inc))
	}
}

func TestSettings(t *testing.T) {
	t.Run("init distro and later matchIndent", func(t *testing.T) {
		c := newClient(t, clientOpts{config: true, initOptions: `{"distro":"ubuntu-22.04"}`})
		c.settle()
		c.s.mu.Lock()
		if c.s.cfg.distro.ID != "ubuntu-22.04" {
			t.Errorf("distro %s", c.s.cfg.distro.ID)
		}
		c.s.mu.Unlock()
		c.notifyServer("workspace/didChangeConfiguration", map[string]any{"settings": map[string]any{"sshd-config": map[string]any{"matchIndent": "  "}}})
		c.settle()
		c.s.mu.Lock()
		defer c.s.mu.Unlock()
		if c.s.cfg.matchIndent != "  " || c.s.cfg.distro.ID != "ubuntu-22.04" {
			t.Errorf("cfg %+v", c.s.cfg)
		}
	})
	t.Run("change while pull waits wins", func(t *testing.T) {
		gate := make(chan struct{})
		c := newClient(t, clientOpts{config: true, initOptions: `{"distro":"debian-12"}`, configReply: func() jsontext.Value {
			<-gate
			return jsontext.Value(`{"distro":"ubuntu-22.04"}`)
		}})
		c.notifyServer("workspace/didChangeConfiguration", map[string]any{"settings": map[string]any{"distro": "debian-13"}})
		close(gate)
		c.settle()
		c.s.mu.Lock()
		defer c.s.mu.Unlock()
		if c.s.cfg.distro.ID != "debian-13" {
			t.Errorf("distro %s", c.s.cfg.distro.ID)
		}
	})
	t.Run("bad baseDir falls back", func(t *testing.T) {
		c := newClient(t, clientOpts{initOptions: `{"baseDir":"/etc/ssh"}`})
		c.notifyServer("workspace/didChangeConfiguration", map[string]any{"settings": map[string]any{"baseDir": 5}})
		c.settle()
		c.mu.Lock()
		if len(c.messages) != 1 || !strings.Contains(c.messages[0], "baseDir") {
			t.Errorf("messages %v", c.messages)
		}
		c.mu.Unlock()
		c.s.mu.Lock()
		defer c.s.mu.Unlock()
		if c.s.cfg.baseDir != "/etc/ssh" {
			t.Errorf("baseDir %q", c.s.cfg.baseDir)
		}
	})
	t.Run("unknown distro gives one message", func(t *testing.T) {
		c := newClient(t, clientOpts{config: true, initOptions: `{"distro":"ubuntu-20.04"}`})
		c.settle()
		c.mu.Lock()
		defer c.mu.Unlock()
		if len(c.messages) != 1 || !strings.Contains(c.messages[0], "ubuntu-24.04") {
			t.Errorf("messages %v", c.messages)
		}
	})
	t.Run("null section and null key", func(t *testing.T) {
		c := newClient(t, clientOpts{initOptions: `{"matchIndent":"\t"}`})
		c.notifyServer("workspace/didChangeConfiguration", map[string]any{"settings": map[string]any{"matchIndent": "    "}})
		c.notifyServer("workspace/didChangeConfiguration", map[string]any{"settings": map[string]any{"sshd-config": nil}})
		c.settle()
		c.s.mu.Lock()
		if c.s.cfg.matchIndent != "    " {
			t.Errorf("non-object section should be no change: %q", c.s.cfg.matchIndent)
		}
		c.s.mu.Unlock()
		c.notifyServer("workspace/didChangeConfiguration", map[string]any{"settings": map[string]any{"matchIndent": nil}})
		c.settle()
		c.s.mu.Lock()
		if c.s.cfg.matchIndent != "\t" {
			t.Errorf("null key should fall back: %q", c.s.cfg.matchIndent)
		}
		c.s.mu.Unlock()
		c.mu.Lock()
		defer c.mu.Unlock()
		if len(c.messages) != 0 {
			t.Errorf("messages %v", c.messages)
		}
	})
	t.Run("same invalid key twice", func(t *testing.T) {
		dir := tempDir(t)
		c := newClient(t, clientOpts{})
		for i := 0; i < 2; i++ {
			c.notifyServer("workspace/didChangeConfiguration", map[string]any{"settings": map[string]any{"matchIndent": "x"}})
		}
		c.open(filepath.Join(dir, "a.conf"), "Port 22\n")
		c.open(filepath.Join(dir, "b.conf"), "Port 22\n")
		c.settle()
		c.mu.Lock()
		defer c.mu.Unlock()
		if len(c.messages) != 2 {
			t.Errorf("messages %v", c.messages)
		}
	})
	t.Run("relative baseDir follows folders for untitled", func(t *testing.T) {
		a := writeFiles(t, tempDir(t), map[string]string{"conf/x.conf": "NotAKeyword x\n"})
		b := writeFiles(t, tempDir(t), map[string]string{"conf/x.conf": "Port 22\n"})
		c := newClient(t, clientOpts{folders: []string{a}, initOptions: `{"baseDir":"conf"}`})
		u := "untitled:Untitled-2"
		c.openURI(u, "Include x.conf\n")
		inc := fileURI(filepath.Join(a, "conf", "x.conf"))
		c.waitFor("finding from folder a", func() bool { return c.has(inc, "unknown keyword") })
		c.notifyServer("workspace/didChangeWorkspaceFolders", map[string]any{"event": map[string]any{
			"added":   []map[string]any{{"uri": fileURI(b), "name": "b"}},
			"removed": []map[string]any{{"uri": fileURI(a), "name": "a"}},
		}})
		c.waitFor("finding from folder a cleared", func() bool { return len(c.diags[inc]) == 0 })
	})
}

func TestBaseDirDoesNotAffectFileDocuments(t *testing.T) {
	dir := writeFiles(t, tempDir(t), map[string]string{"x.conf": "NotAKeyword x\n"})
	other := writeFiles(t, tempDir(t), map[string]string{"x.conf": "Port 22\n"})
	c := newClient(t, clientOpts{folders: []string{dir}, initOptions: `{"baseDir":"` + other + `"}`})
	c.open(filepath.Join(dir, "sshd_config"), "Include x.conf\n")
	inc := fileURI(filepath.Join(dir, "x.conf"))
	c.waitFor("finding next to the file", func() bool { return c.has(inc, "unknown keyword") })
}

func TestSavedUnderSymlinkedDirectory(t *testing.T) {
	real := tempDir(t)
	parent := tempDir(t)
	link := filepath.Join(parent, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, clientOpts{folders: []string{real}, distro: "ubuntu-24.04"})
	newFile := filepath.Join(link, "new.conf")
	u := c.open(newFile, "NotAKeyword x\n")
	c.open(filepath.Join(real, "sshd_config"), "Include new.conf\n")
	if err := os.WriteFile(newFile, []byte("Port 22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c.save(u)
	// The buffer, not the saved file, is what the entry point reads.
	c.waitFor("finding from the buffer", func() bool { return c.has(u, "unknown keyword") })
}
