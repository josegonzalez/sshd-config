package lint

import (
	goflag "flag"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = goflag.Bool("update", false, "rewrite the golden files in testdata/findings")

// goldenMeta are the files in a case directory that describe the case rather
// than being part of the config tree.
var goldenMeta = map[string]bool{"golden.txt": true, "distro": true, "options": true}

// goldenSetup holds per-case setup run in the copied case directory, for
// things testdata can't hold (such as broken symlinks).
var goldenSetup = map[string]func(t *testing.T){
	"include-broken-symlink":         brokenIncludeSymlink,
	"include-broken-symlink-no-root": brokenIncludeSymlink,
}

func brokenIncludeSymlink(t *testing.T) {
	if err := os.MkdirAll("conf.d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing.conf", filepath.Join("conf.d", "broken.conf")); err != nil {
		t.Fatal(err)
	}
}

// TestGolden lints each testdata/findings/<case>/sshd_config and compares the
// CLI output with <case>/golden.txt. Run with -update to rewrite them.
func TestGolden(t *testing.T) {
	cases, err := os.ReadDir(filepath.Join("testdata", "findings"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if !c.IsDir() {
			continue
		}
		name := c.Name()
		t.Run(name, func(t *testing.T) {
			src, err := filepath.Abs(filepath.Join("testdata", "findings", name))
			if err != nil {
				t.Fatal(err)
			}
			got := lintGoldenCase(t, name, src)
			goldenPath := filepath.Join(src, "golden.txt")
			if *update {
				if err := os.WriteFile(goldenPath, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("output differs from %s:\ngot:\n%s\nwant:\n%s", goldenPath, got, want)
			}
		})
	}
}

func lintGoldenCase(t *testing.T, name, src string) string {
	t.Helper()
	id, err := os.ReadFile(filepath.Join(src, "distro"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := LookupDistro(strings.TrimSpace(string(id)))
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{Distro: d, Root: "."}
	if o, err := os.ReadFile(filepath.Join(src, "options")); err == nil {
		for _, line := range strings.Fields(string(o)) {
			switch line {
			case "root=none":
				opts.Root = ""
			default:
				t.Fatalf("unknown option %q", line)
			}
		}
	}

	dir := t.TempDir()
	copyCase(t, src, dir)
	t.Chdir(dir)
	if setup := goldenSetup[name]; setup != nil {
		setup(t)
	}
	findings, err := File("sshd_config", opts)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, f := range findings {
		b.WriteString(f.String())
		b.WriteByte('\n')
	}
	return b.String()
}

func copyCase(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "." || goldenMeta[rel] {
			return nil
		}
		target := filepath.Join(dst, rel)
		if e.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}
