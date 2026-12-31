package sshdconfig

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const sample = `Include /etc/ssh/sshd_config.d/*.conf
# comment
PasswordAuthentication yes
Port 2222
Port 22

# Per-user overrides
Match User backup
    ForceCommand internal-sftp
    PasswordAuthentication no
`

func TestRoundTripIsByteIdentical(t *testing.T) {
	inputs := []string{
		sample,
		"",
		"Port 22",
		"Port 22\r\n#comment\r\n",
		"\n\n  \t\nKey=value\n",
	}
	for _, in := range inputs {
		if got := string(Parse([]byte(in)).Bytes()); got != in {
			t.Errorf("round trip changed input:\nin:  %q\nout: %q", in, got)
		}
	}
}

func TestParseLine(t *testing.T) {
	tests := []struct {
		raw     string
		keyword string
		value   string
		args    []string
	}{
		{"Port 22", "Port", "22", []string{"22"}},
		{"Port=22", "Port", "22", []string{"22"}},
		{"Port = 22", "Port", "22", []string{"22"}},
		{"Port= 22", "Port", "22", []string{"22"}},
		{"\tport\t22  ", "port", "22", []string{"22"}},
		{"    ForceCommand internal-sftp", "ForceCommand", "internal-sftp", []string{"internal-sftp"}},
		{`Banner "/etc/my banner"`, "Banner", `"/etc/my banner"`, []string{"/etc/my banner"}},
		{`AcceptEnv LANG LC_* # trailing comment`, "AcceptEnv", "LANG LC_* # trailing comment", []string{"LANG", "LC_*"}},
		{`Subsystem sftp /usr/lib/openssh/sftp-server -l INFO`, "Subsystem", "sftp /usr/lib/openssh/sftp-server -l INFO", []string{"sftp", "/usr/lib/openssh/sftp-server", "-l", "INFO"}},
		{"# Port 22", "", "", nil},
		{"   ", "", "", nil},
		{"Port", "Port", "", nil},
	}
	for _, tt := range tests {
		l := parseLine(tt.raw)
		if l.Keyword != tt.keyword || l.Value != tt.value || !reflect.DeepEqual(l.Args, tt.args) {
			t.Errorf("parseLine(%q) = %q %q %q, want %q %q %q", tt.raw, l.Keyword, l.Value, l.Args, tt.keyword, tt.value, tt.args)
		}
	}
}

func TestSplitArgsQuotes(t *testing.T) {
	if _, err := SplitArgs(`"unterminated`); err != ErrQuotes {
		t.Errorf("want ErrQuotes, got %v", err)
	}
	got, err := SplitArgs(`a\ b 'c d' "e\"f"`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a b", "c d", `e"f`}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestMatchBlocks(t *testing.T) {
	c := Parse([]byte(sample))
	for _, l := range c.Lines {
		inMatch := l.Num >= 8
		if (l.Match != 0) != inMatch {
			t.Errorf("line %d %q: Match=%d", l.Num, l.Raw, l.Match)
		}
	}
	if got := c.Get("passwordauthentication"); !reflect.DeepEqual(got, []string{"yes"}) {
		t.Errorf("Get ignores case and Match blocks: got %q", got)
	}
	if got := c.Get("Port"); !reflect.DeepEqual(got, []string{"2222", "22"}) {
		t.Errorf("Get keeps file order: got %q", got)
	}
}

func TestSetKeepsLayout(t *testing.T) {
	c := Parse([]byte(sample))
	c.Set("passwordauthentication", "no")
	c.Set("X11Forwarding", "no")
	want := `Include /etc/ssh/sshd_config.d/*.conf
# comment
PasswordAuthentication no
Port 2222
Port 22

X11Forwarding no
# Per-user overrides
Match User backup
    ForceCommand internal-sftp
    PasswordAuthentication no
`
	if got := string(c.Bytes()); got != want {
		t.Errorf("Set:\n%s\nwant:\n%s", got, want)
	}
}

func TestSetCollapsesDuplicates(t *testing.T) {
	c := Parse([]byte(sample))
	c.Set("Port", "2200")
	if got := c.Get("Port"); !reflect.DeepEqual(got, []string{"2200"}) {
		t.Errorf("got %q", got)
	}
	// The Match block keeps its own PasswordAuthentication.
	c.Set("PasswordAuthentication", "no")
	last := c.Lines[len(c.Lines)-1]
	if last.Raw != "    PasswordAuthentication no" || last.Match != 1 {
		t.Errorf("Match block line changed: %q (Match=%d)", last.Raw, last.Match)
	}
}

func TestAddAndUnset(t *testing.T) {
	c := Parse([]byte(sample))
	c.Add("Port", "2200")
	if got := c.Get("Port"); !reflect.DeepEqual(got, []string{"2222", "22", "2200"}) {
		t.Errorf("Add: got %q", got)
	}
	if c.Lines[5].Raw != "Port 2200" {
		t.Errorf("Add should go after the last Port line, got line %q", c.Lines[5].Raw)
	}
	if n := c.Unset("port"); n != 3 {
		t.Errorf("Unset removed %d, want 3", n)
	}
	if n := c.Unset("PasswordAuthentication"); n != 1 {
		t.Errorf("Unset should leave Match blocks alone, removed %d", n)
	}
	want := `Include /etc/ssh/sshd_config.d/*.conf
# comment

# Per-user overrides
Match User backup
    ForceCommand internal-sftp
    PasswordAuthentication no
`
	if got := string(c.Bytes()); got != want {
		t.Errorf("Unset:\n%s\nwant:\n%s", got, want)
	}
}

func TestSetOnEmptyFile(t *testing.T) {
	c := Parse(nil)
	c.Set("Port", "22")
	if got := string(c.Bytes()); got != "Port 22\n" {
		t.Errorf("got %q", got)
	}
}

func TestWriteFileIsAtomicAndKeepsMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(path, []byte(sample), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}

	c, err := ReadFile(link)
	if err != nil {
		t.Fatal(err)
	}
	c.Set("Port", "22")
	if err := c.WriteFile(link); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("symlink was replaced instead of its target")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("temporary file left behind: %v", entries)
	}
	got, _ := os.ReadFile(path)
	c2 := Parse(got)
	if v := c2.Get("Port"); !reflect.DeepEqual(v, []string{"22"}) {
		t.Errorf("written Port = %q", v)
	}
}

func TestWriteFileMissing(t *testing.T) {
	c := Parse([]byte("Port 22\n"))
	if err := c.WriteFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("want an error for a missing file")
	}
}
