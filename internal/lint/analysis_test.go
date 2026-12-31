package lint

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// analyzeIn writes config to dir/sshd_config plus extra files and analyzes it.
func analyzeIn(t *testing.T, dir, distro, config string, extra map[string]string, opts Options) (*Analysis, string) {
	t.Helper()
	for name, body := range extra {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(path, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := LookupDistro(distro)
	if err != nil {
		t.Fatal(err)
	}
	opts.Distro = d
	if opts.Root == "" {
		opts.Root = dir
	}
	a, err := Analyze(context.Background(), path, []byte(config), opts)
	if err != nil {
		t.Fatal(err)
	}
	return a, path
}

func analyzeString(t *testing.T, distro, config string, extra map[string]string) (*Analysis, string) {
	t.Helper()
	return analyzeIn(t, t.TempDir(), distro, config, extra, Options{})
}

// rangeText is the text a finding's range covers in its file.
func rangeText(t *testing.T, a *Analysis, f Finding) string {
	t.Helper()
	file := a.Files[f.File]
	if file == nil {
		t.Fatalf("no parsed file for %s", f.File)
	}
	return string(file.Src[f.Range.Start.Offset:f.Range.End.Offset])
}

func TestRangesAndCodes(t *testing.T) {
	tests := []struct {
		distro, config string
		code, text     string
	}{
		{"ubuntu-24.04", "NotAKeyword yes\n", CodeUnknownKeyword, "NotAKeyword"},
		{"ubuntu-24.04", "PerSourcePenalties authfail:5m\n", CodeUnsupportedOnDistro, "PerSourcePenalties"},
		{"ubuntu-24.04", "Match User x\n  Ciphers aes128-ctr\n", CodeNotInMatch, "Ciphers"},
		{"ubuntu-24.04", "UsePrivilegeSeparation sandbox\n", CodeDeprecated, "UsePrivilegeSeparation"},
		{"ubuntu-24.04", "Protocol 2\n", CodeIgnored, "Protocol"},
		{"ubuntu-24.04", "KerberosGetAFSToken no\n", CodeUnsupported, "KerberosGetAFSToken"},
		{"ubuntu-24.04", "KeepAlive yes\n", CodeAlias, "KeepAlive"},
		{"ubuntu-24.04", "Port 22\nport 23 \n", "", ""},
		{"ubuntu-24.04", "X11Forwarding no\nX11Forwarding yes\n", CodeDuplicate, "X11Forwarding"},
		{"ubuntu-24.04", "Banner\n", CodeMissingArgument, "Banner"},
		{"ubuntu-24.04", "Banner a \"b c\n", CodeQuotes, `"b c`},
		{"ubuntu-24.04", "PasswordAuthentication maybe # why\n", CodeInvalidValue, "maybe"},
		{"ubuntu-24.04", "Port 22 23 24\n", CodeInvalidValue, "23 24"},
		{"ubuntu-24.04", "IPQoS a b c\n", CodeInvalidValue, "c"},
		{"ubuntu-24.04", "AcceptEnv LANG BAD=1\n", CodeInvalidValue, "BAD=1"},
		{"ubuntu-24.04", "Ciphers aes128-ctr,bogus,aes256-ctr\n", CodeInvalidValue, "bogus"},
		{"ubuntu-24.04", "Ciphers \"aes128-ctr,bogus\"\n", CodeInvalidValue, `"aes128-ctr,bogus"`},
		{"ubuntu-24.04", "Ciphers aes128-ctr,,aes256-ctr\n", CodeInvalidValue, ""},
		{"ubuntu-24.04", "ListenAddress a b # c\n", CodeInvalidValue, "a b"},
		{"ubuntu-24.04", "RekeyLimit 1G soon\n", CodeInvalidValue, "1G soon"},
		{"ubuntu-24.04", "StreamLocalBindMask 0888\n", CodeInvalidValue, "0888"},
		{"ubuntu-24.04", "Subsystem sftp a\nSubsystem sftp b\n", CodeDuplicateSubsystem, "sftp"},
		{"ubuntu-24.04", "Match User x Bogus y\n", CodeBadMatch, "Bogus"},
		{"ubuntu-24.04", "Match User x Group\n", CodeBadMatch, "Group"},
		{"ubuntu-24.04", "Include missing/[\n", CodeInclude, "missing/["},
		{"ubuntu-24.04", "PermitRootLogin yes # comment\n", CodeBestPractice, "yes"},
		{"ubuntu-24.04", "Ciphers aes128-ctr,aes128-cbc\n", CodeBestPractice, "aes128-cbc"},
		{"ubuntu-24.04", "Ciphers aes128-cbc,3des-cbc\n", CodeBestPractice, "aes128-cbc,3des-cbc"},
		{"ubuntu-24.04", "HostKey /etc/ssh/ssh_host_ecdsa_key\n", CodeBestPractice, "/etc/ssh/ssh_host_ecdsa_key"},
		{"debian-12", "RequiredRSASize 2048\n", CodeBestPractice, "2048"},
	}
	for _, tt := range tests {
		a, _ := analyzeString(t, tt.distro, tt.config, nil)
		if tt.code == "" {
			if len(a.Findings) != 0 {
				t.Errorf("%q: unexpected findings:\n%s", tt.config, summarize(a.Findings))
			}
			continue
		}
		var found bool
		for _, f := range a.Findings {
			if f.Code != tt.code {
				continue
			}
			found = true
			if got := rangeText(t, a, f); got != tt.text {
				t.Errorf("%q: %s range covers %q, want %q", tt.config, f.Code, got, tt.text)
			}
		}
		if !found {
			t.Errorf("%q: no %s finding:\n%s", tt.config, tt.code, summarize(a.Findings))
		}
	}
}

func TestRelated(t *testing.T) {
	a, path := analyzeString(t, "ubuntu-24.04", "Port 22\nX11Forwarding no\nX11Forwarding yes\nSubsystem sftp a\nSubsystem sftp b\n", nil)
	if len(a.Findings) != 2 {
		t.Fatalf("got:\n%s", summarize(a.Findings))
	}
	for i, wantLine := range []int{2, 4} {
		f := a.Findings[i]
		if len(f.Related) != 1 || f.Related[0].File != path || f.Related[0].Range.Start.Line != wantLine {
			t.Errorf("%s: related %v, want line %d", f.Code, f.Related, wantLine)
		}
	}
}

// applyEdits applies edits to one file's source.
func applyEdits(src []byte, edits []Edit) []byte {
	sort.Slice(edits, func(i, j int) bool { return edits[i].Range.Start.Offset > edits[j].Range.Start.Offset })
	out := append([]byte(nil), src...)
	for _, e := range edits {
		out = append(out[:e.Range.Start.Offset], append([]byte(e.NewText), out[e.Range.End.Offset:]...)...)
	}
	return out
}

func TestFixes(t *testing.T) {
	tests := []struct {
		name, distro, config string
		code                 string
		safe                 bool
		want                 string // config after the fix
	}{
		{"alias", "ubuntu-24.04", "KeepAlive yes\n", CodeAlias, true, "TCPKeepAlive yes\n"},
		{"deprecated", "ubuntu-24.04", "Port 22\nUsePrivilegeSeparation sandbox\nX11Forwarding no\n", CodeDeprecated, true, "Port 22\nX11Forwarding no\n"},
		{"ignored last line", "ubuntu-24.04", "Port 22\nProtocol 2", CodeIgnored, true, "Port 22"},
		{"unsupported", "ubuntu-24.04", "KerberosGetAFSToken no\n", CodeUnsupported, true, ""},
		{"duplicate", "ubuntu-24.04", "X11Forwarding no\nX11Forwarding yes\n", CodeDuplicate, false, "X11Forwarding no\n"},
		{"unsupported algorithms", "ubuntu-24.04", "Ciphers +aes128-ctr,bogus,aes256-ctr,nope\n", CodeInvalidValue, false, "Ciphers +aes128-ctr,aes256-ctr\n"},
		{"not recommended", "ubuntu-24.04", "Ciphers ^aes128-ctr,aes128-cbc\n", CodeBestPractice, false, "Ciphers ^aes128-ctr\n"},
		{"replace with recommended", "ubuntu-24.04", "MACs hmac-sha1\n", CodeBestPractice, false,
			"MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com\n"},
		{"exact rule", "ubuntu-24.04", "PermitRootLogin yes # keep\n", CodeBestPractice, false, "PermitRootLogin no # keep\n"},
		{"rsa size", "debian-12", "RequiredRSASize 2048\n", CodeBestPractice, false, "RequiredRSASize 3072\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, path := analyzeString(t, tt.distro, tt.config, nil)
			var fix *Fix
			for _, f := range a.Findings {
				if f.Code == tt.code && len(f.Fixes) > 0 {
					fix = &f.Fixes[0]
				}
			}
			if fix == nil {
				t.Fatalf("no %s fix:\n%s", tt.code, summarize(a.Findings))
			}
			if fix.Safe != tt.safe {
				t.Errorf("Safe = %v, want %v", fix.Safe, tt.safe)
			}
			for _, e := range fix.Edits {
				if e.File != path {
					t.Fatalf("edit for %s, want %s", e.File, path)
				}
			}
			got := applyEdits([]byte(tt.config), fix.Edits)
			if string(got) != tt.want {
				t.Fatalf("after fix:\n%q\nwant:\n%q", got, tt.want)
			}
			after, _ := analyzeString(t, tt.distro, string(got), nil)
			for _, f := range after.Findings {
				if f.Code == tt.code || f.Severity == Error {
					t.Errorf("after fix: %s", f)
				}
			}
		})
	}
}

func TestNoFix(t *testing.T) {
	tests := []struct {
		name, distro, config string
		code                 string
	}{
		{"all unsupported", "ubuntu-24.04", "Ciphers bogus,nope\n", CodeInvalidValue},
		{"gssapi dash", "ubuntu-24.04", "GSSAPIKexAlgorithms -bogus\n", CodeInvalidValue},
	}
	for _, tt := range tests {
		a, _ := analyzeString(t, tt.distro, tt.config, nil)
		if len(a.Findings) != 1 || a.Findings[0].Code != tt.code {
			t.Fatalf("%s: got:\n%s", tt.name, summarize(a.Findings))
		}
		if len(a.Findings[0].Fixes) != 0 {
			t.Errorf("%s: unexpected fix %v", tt.name, a.Findings[0].Fixes)
		}
	}
}

func TestDashLists(t *testing.T) {
	expect(t, lintString(t, "ubuntu-24.04", "Ciphers -bogus\nPubkeyAcceptedAlgorithms -nope*\n", nil))
	expect(t, lintString(t, "ubuntu-24.04", "Ciphers -aes128-cbc extra\n", nil), "error: Ciphers: expected 1 argument")
	expect(t, lintString(t, "ubuntu-24.04", "GSSAPIKexAlgorithms -bogus\n", nil), `error: GSSAPIKexAlgorithms: "bogus" is not supported`)
}

func TestNoDuplicateFixForRepeatedWalks(t *testing.T) {
	// The same file included twice is reported as a duplicate of itself.
	a, _ := analyzeString(t, "ubuntu-24.04", "Include conf.d/*.conf\nInclude conf.d/a.conf\n", map[string]string{
		"conf.d/a.conf": "X11Forwarding no\n",
	})
	assertNoDuplicateFix(t, a)

	// The same file through a symlinked directory and its real path.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "conf.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("conf.d", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	a, _ = analyzeIn(t, dir, "ubuntu-24.04", "Include conf.d/*.conf\nInclude link/a.conf\n", map[string]string{
		"conf.d/a.conf": "X11Forwarding no\n",
	}, Options{})
	assertNoDuplicateFix(t, a)
}

func assertNoDuplicateFix(t *testing.T, a *Analysis) {
	t.Helper()
	var dups int
	for _, f := range a.Findings {
		if f.Code == CodeDuplicate {
			dups++
			if len(f.Fixes) != 0 {
				t.Errorf("duplicate fix offered for a line walked twice: %s", f)
			}
		}
	}
	if dups == 0 {
		t.Fatalf("expected a duplicate finding:\n%s", summarize(a.Findings))
	}
}

func TestTwoSelfIncludes(t *testing.T) {
	findings := lintString(t, "ubuntu-24.04", "Include loop.conf\n", map[string]string{
		"loop.conf": "Include loop.conf\nInclude loop.conf\n",
	})
	if len(findings) != 2 {
		t.Fatalf("want 2 findings, got %d:\n%s", len(findings), summarize(findings))
	}
	for _, f := range findings {
		if f.Code != CodeIncludeCycle {
			t.Errorf("got %s", f.Code)
		}
	}
}

func TestMaxFileBytes(t *testing.T) {
	a, _ := analyzeIn(t, t.TempDir(), "ubuntu-24.04", "Include big.conf\nNotAKeyword x\n", map[string]string{
		"big.conf": "# " + strings.Repeat("x", 2046) + "\n",
	}, Options{MaxFileBytes: 1024})
	expect(t, a.Findings, "error: larger than 1024 bytes; not read", `error: unknown keyword "NotAKeyword"`)
}

func TestNoRelativeIncludes(t *testing.T) {
	dir := t.TempDir()
	abs := filepath.Join(dir, "abs.conf")
	if err := os.WriteFile(abs, []byte("NotAKeyword x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := "Include rel.conf\nInclude " + abs + "\n"
	a, err := Analyze(context.Background(), "untitled:Untitled-1", []byte(src), Options{NoRelativeIncludes: true})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, a.Findings, "warning: relative path with no base directory", `error: unknown keyword "NotAKeyword"`)
}

func TestOverlayThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.conf")
	if err := os.WriteFile(real, []byte("X11Forwarding no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.conf", filepath.Join(dir, "link.conf")); err != nil {
		t.Fatal(err)
	}
	overlay := map[string][]byte{CanonicalPath(real): []byte("NotAKeyword x\n")}
	a, _ := analyzeIn(t, dir, "ubuntu-24.04", "Include link.conf\n", nil, Options{Overlay: overlay})
	expect(t, a.Findings, `error: unknown keyword "NotAKeyword"`)
}

func TestAnalyzeCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a, err := Analyze(ctx, "sshd_config", []byte("Port 22\n"), Options{})
	if a != nil || err != context.Canceled {
		t.Errorf("got %v, %v", a, err)
	}
}

func TestAnalysisRecords(t *testing.T) {
	a, path := analyzeString(t, "ubuntu-24.04", "Include a.conf\nPort 22\nMatch User x\n  X11Forwarding no\n", map[string]string{
		"a.conf": "X11Forwarding yes\n",
	})
	inc := filepath.Join(filepath.Dir(path), "a.conf")
	if len(a.Includes) != 1 || a.Includes[0].Pattern != "a.conf" || len(a.Includes[0].Paths) != 1 || a.Includes[0].Paths[0] != inc {
		t.Errorf("includes: %+v", a.Includes)
	}
	if a.Files[inc] == nil || a.Files[path] == nil {
		t.Errorf("files: %v", a.Files)
	}
	if loc := a.Effective[Context{0, "X11Forwarding"}]; loc.File != inc {
		t.Errorf("effective global X11Forwarding: %v", loc)
	}
	if loc := a.Effective[Context{1, "X11Forwarding"}]; loc.File != path || loc.Range.Start.Line != 4 {
		t.Errorf("effective Match X11Forwarding: %v", loc)
	}
	if n := len(a.Occurrences["X11Forwarding"]); n != 2 {
		t.Errorf("X11Forwarding occurrences: %d", n)
	}
	if !a.Reached(a.Effective[Context{0, "X11Forwarding"}]) {
		t.Error("included directive should be reached once")
	}
	if a.Canonical[inc] != CanonicalPath(inc) {
		t.Errorf("canonical: %v", a.Canonical)
	}
}

func TestKeywordDocs(t *testing.T) {
	for _, k := range keywords {
		if keywordDocs[strings.ToLower(k.name)] == "" {
			t.Errorf("%s has no doc entry", k.name)
		}
	}
}

func TestKeywordInfo(t *testing.T) {
	d, _ := LookupDistro("ubuntu-22.04")
	info, ok := LookupKeyword(d, "requiredrsasize")
	if !ok || info.Available || info.Since != "9.2" || info.Name != "RequiredRSASize" {
		t.Errorf("RequiredRSASize on 22.04: %+v", info)
	}
	info, _ = LookupKeyword(d, "PasswordAuthentication")
	if !info.MatchAllowed || strings.Join(info.Values, ",") != "yes,no" || info.Doc == "" {
		t.Errorf("PasswordAuthentication: %+v", info)
	}
	if CanonicalKeyword("challengeresponseauthentication") != "KbdInteractiveAuthentication" {
		t.Error("alias canonical name")
	}
	if len(Algorithms(d, "Ciphers")) == 0 || Algorithms(d, "Port") != nil {
		t.Error("Algorithms")
	}
	if len(RecommendedAlgorithms(d, "MACs")) == 0 || len(Keywords(d)) != len(keywords) {
		t.Error("RecommendedAlgorithms or Keywords")
	}
}
