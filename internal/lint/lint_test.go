package lint

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lintString writes config to a temporary sshd_config (plus any extra files,
// keyed by path relative to the temporary directory) and lints it.
func lintString(t *testing.T, distro, config string, extra map[string]string) []Finding {
	t.Helper()
	dir := t.TempDir()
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
	findings, err := File(path, Options{Distro: d, Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

func summarize(findings []Finding) string {
	var b strings.Builder
	for _, f := range findings {
		fmt.Fprintf(&b, "%s:%d %s: %s\n", filepath.Base(f.File), f.Line, f.Severity, f.Message)
	}
	return b.String()
}

// expect checks that findings contain exactly the wanted severities, in
// order, and that each message contains the wanted text.
func expect(t *testing.T, findings []Finding, want ...string) {
	t.Helper()
	if len(findings) != len(want) {
		t.Fatalf("got %d findings, want %d:\n%s", len(findings), len(want), summarize(findings))
	}
	for i, w := range want {
		sev, text, _ := strings.Cut(w, ": ")
		f := findings[i]
		if f.Severity.String() != sev || !strings.Contains(f.Message, text) {
			t.Errorf("finding %d = %s: %s, want %s: ...%s...", i, f.Severity, f.Message, sev, text)
		}
	}
}

func TestStockConfigsAreClean(t *testing.T) {
	for _, d := range Distros {
		t.Run(d.ID, func(t *testing.T) {
			path := filepath.Join("testdata", "stock", d.ID+".sshd_config")
			findings, err := File(path, Options{Distro: d, Root: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			expect(t, findings)
		})
	}
}

func TestKeywordAvailabilityByDistro(t *testing.T) {
	tests := []struct {
		config string
		ok     []string // distros that accept it; the rest must error
	}{
		{"RequiredRSASize 4096\n", []string{"debian-12", "ubuntu-24.04", "debian-13", "ubuntu-26.04"}},
		{"ChannelTimeout session=5m\n", []string{"debian-12", "ubuntu-24.04", "debian-13", "ubuntu-26.04"}},
		{"PerSourcePenalties authfail:5m\n", []string{"debian-13", "ubuntu-26.04"}},
		{"KexAlgorithms mlkem768x25519-sha256\n", []string{"debian-13", "ubuntu-26.04"}},
		{"KexAlgorithms sntrup761x25519-sha512\n", []string{"debian-12", "debian-13", "ubuntu-26.04"}},
		{"HostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n", []string{"ubuntu-22.04", "debian-12", "ubuntu-24.04", "debian-13", "ubuntu-26.04"}},
		{"PubkeyAcceptedAlgorithms +ssh-dss\n", []string{"ubuntu-22.04", "debian-12", "ubuntu-24.04"}},
		{"Match User x\n  Subsystem sftp internal-sftp\n", []string{"ubuntu-24.04", "debian-13", "ubuntu-26.04"}},
		{"Match invalid-user\n  PasswordAuthentication no\n", []string{"debian-13", "ubuntu-26.04"}},
		{"Subsystem sftp a\nSubsystem sftp b\n", []string{"ubuntu-24.04", "debian-13", "ubuntu-26.04"}},
	}
	for _, tt := range tests {
		accepted := map[string]bool{}
		for _, id := range tt.ok {
			accepted[id] = true
		}
		for _, d := range Distros {
			findings := lintString(t, d.ID, tt.config, nil)
			if got := !HasErrors(findings, false); got != accepted[d.ID] {
				t.Errorf("%q on %s: accepted=%v, want %v\n%s", tt.config, d.ID, got, accepted[d.ID], summarize(findings))
			}
		}
	}
}

func TestAnyAcceptsUnion(t *testing.T) {
	findings := lintString(t, "any", "KexAlgorithms mlkem768x25519-sha256\nRequiredRSASize 4096\n", nil)
	expect(t, findings)
}

func TestValueErrors(t *testing.T) {
	findings := lintString(t, "ubuntu-24.04", `PasswordAuthentication maybe
Port 70000
LoginGraceTime soon
NotAKeyword yes
Banner
MaxStartups 10:300:100
`, nil)
	expect(t, findings,
		`error: PasswordAuthentication: expected one of yes, no, got "maybe"`,
		"error: Port: expected a port number",
		"error: LoginGraceTime: expected a time",
		`error: unknown keyword "NotAKeyword"`,
		`error: no argument after keyword "Banner"`,
		"error: MaxStartups:",
	)
}

func TestCaseAndSeparators(t *testing.T) {
	findings := lintString(t, "ubuntu-24.04", "passwordauthentication=NO\nPORT = 2222\n", nil)
	expect(t, findings)
}

func TestDeprecatedAndAliases(t *testing.T) {
	findings := lintString(t, "debian-12", `Protocol 2
UsePrivilegeSeparation sandbox
ChallengeResponseAuthentication yes
KerberosGetAFSToken no
`, nil)
	expect(t, findings,
		"warning: Protocol is ignored",
		"warning: UsePrivilegeSeparation is deprecated",
		"warning: ChallengeResponseAuthentication is an old name for KbdInteractiveAuthentication",
		`warning: best practice: KbdInteractiveAuthentication should be "no", got "yes"`,
		"warning: KerberosGetAFSToken is not supported",
	)
}

func TestFirstValueWins(t *testing.T) {
	findings := lintString(t, "ubuntu-24.04", `PasswordAuthentication no
PasswordAuthentication yes
Port 22
Port 2222
Match User backup
  PasswordAuthentication no
`, nil)
	expect(t, findings, "warning: PasswordAuthentication is already set at")
}

func TestMatchScope(t *testing.T) {
	findings := lintString(t, "ubuntu-26.04", `Match User backup
  Ciphers aes128-ctr
  PasswordAuthentication yes
Match all
  X11Forwarding no
`, nil)
	expect(t, findings,
		"error: Ciphers is not allowed inside a Match block",
		`warning: best practice: PasswordAuthentication should be "no", got "yes"`,
	)
}

func TestMatchCriteria(t *testing.T) {
	findings := lintString(t, "ubuntu-24.04", `Match User=backup
  X11Forwarding no
Match Bogus x
  X11Forwarding no
Match all User x
  X11Forwarding no
Match User
  X11Forwarding no
`, nil)
	expect(t, findings,
		`error: Match: unsupported criterion "Bogus"`,
		`error: Match: "all" cannot be combined`,
		`error: Match: missing value for "User"`,
	)
}

func TestIncludes(t *testing.T) {
	findings := lintString(t, "ubuntu-24.04", `Include /etc/ssh/sshd_config.d/*.conf
Include relative.conf
PasswordAuthentication yes
Match User backup
  Include match.conf
`, map[string]string{
		"etc/ssh/sshd_config.d/10-first.conf":  "PasswordAuthentication no\n",
		"etc/ssh/sshd_config.d/20-second.conf": "Match User x\n  X11Forwarding no\n",
		"relative.conf":                        "X11Forwarding no\n",
		"match.conf":                           "Port 22\n",
	})
	expect(t, findings,
		"warning: PasswordAuthentication is already set at", // main file repeats the drop-in's value
		"error: Port is not allowed inside a Match block",
	)
	if !strings.HasSuffix(findings[0].File, "sshd_config") || !strings.Contains(findings[0].Message, "10-first.conf:1") {
		t.Errorf("first finding should point at the drop-in: %v", findings[0])
	}
	if !strings.HasSuffix(findings[1].File, "match.conf") {
		t.Errorf("second finding should be in match.conf: %v", findings[1])
	}
}

func TestIncludeLoop(t *testing.T) {
	findings := lintString(t, "ubuntu-24.04", "Include loop.conf\n", map[string]string{
		"loop.conf": "Include loop.conf\n",
	})
	if len(findings) != 1 || !strings.Contains(findings[0].Message, "nested too deeply") {
		t.Errorf("want one nesting error, got:\n%s", summarize(findings))
	}
}

func TestBestPractices(t *testing.T) {
	config := `KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1
Ciphers chacha20-poly1305@openssh.com,aes128-cbc
MACs hmac-sha2-512-etm@openssh.com,hmac-sha1
HostKey /etc/ssh/ssh_host_ecdsa_key
PermitRootLogin prohibit-password
`
	findings := lintString(t, "ubuntu-24.04", config, nil)
	expect(t, findings,
		"warning: best practice: KexAlgorithms should only use",
		"warning: best practice: Ciphers should only use",
		"warning: best practice: MACs should only use",
		"warning: best practice: HostKey should be one of",
		`warning: best practice: PermitRootLogin should be "no"`,
	)
	if !strings.HasSuffix(findings[0].Message, "not recommended: diffie-hellman-group14-sha1") {
		t.Errorf("only the non-recommended name should be listed: %s", findings[0].Message)
	}
	if HasErrors(findings, false) || !HasErrors(findings, true) {
		t.Error("best-practice findings are warnings, errors only with strict")
	}
}

func TestBestPracticesFollowDistro(t *testing.T) {
	// Post-quantum key exchange only on the 10.x releases.
	config := "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
	expect(t, lintString(t, "ubuntu-24.04", config, nil))
	expect(t, lintString(t, "ubuntu-26.04", config, nil),
		"warning: best practice: KexAlgorithms should only use mlkem768x25519-sha256")

	// RequiredRSASize is checked where it exists.
	expect(t, lintString(t, "debian-12", "RequiredRSASize 2048\n", nil),
		"warning: best practice: RequiredRSASize should be at least 3072")

	// Wildcards are judged by what they select; "-" lists are not judged.
	expect(t, lintString(t, "ubuntu-24.04", "Ciphers aes*-gcm@openssh.com\n", nil))
	expect(t, lintString(t, "ubuntu-24.04", "Ciphers aes*\n", nil),
		"warning: best practice: Ciphers should only use")
	expect(t, lintString(t, "ubuntu-24.04", "Ciphers -aes128-cbc\n", nil))
}

func TestStreamLocalBindMaskWarning(t *testing.T) {
	expect(t, lintString(t, "ubuntu-24.04", "StreamLocalBindMask 0888\n", nil),
		`warning: StreamLocalBindMask: sshd reads "0888" as 0000`)
}

func TestDetectDistro(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "os-release")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if d := DetectDistro(write("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n")); d.ID != "ubuntu-24.04" {
		t.Errorf("got %s", d.ID)
	}
	if d := DetectDistro(write("ID=debian\nVERSION_ID=\"13\"\n")); d.ID != "debian-13" {
		t.Errorf("got %s", d.ID)
	}
	if d := DetectDistro(write("ID=fedora\nVERSION_ID=41\n")); d != Any {
		t.Errorf("unsupported release should fall back to any, got %s", d.ID)
	}
	if d := DetectDistro(filepath.Join(dir, "missing")); d != Any {
		t.Errorf("missing os-release should fall back to any, got %s", d.ID)
	}
}

func TestLookupDistro(t *testing.T) {
	if _, err := LookupDistro("ubuntu-20.04"); err == nil || !strings.Contains(err.Error(), "ubuntu-24.04") {
		t.Errorf("unknown distro error should list valid ones: %v", err)
	}
	if d, err := LookupDistro("Debian-12"); err != nil || d.ID != "debian-12" {
		t.Errorf("lookup should ignore case: %v %v", d, err)
	}
}

// Every keyword the table marks as supported must name a real check, and
// aliases must point at real keywords.
func TestKeywordTable(t *testing.T) {
	for _, k := range keywords {
		switch k.status {
		case supported:
			if k.check == nil && k.name != "Match" {
				t.Errorf("%s has no value check", k.name)
			}
		case alias:
			if lookupKeyword(k.target) == nil {
				t.Errorf("%s aliases unknown %s", k.name, k.target)
			}
		}
	}
}
