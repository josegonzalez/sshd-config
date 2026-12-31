//go:build unix

package lint

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestFIFOIncludeIsNotRead(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe.conf"), 0o644); err != nil {
		t.Fatal(err)
	}
	a, _ := analyzeIn(t, dir, "ubuntu-24.04", "Include pipe.conf\n", nil, Options{})
	expect(t, a.Findings, "warning: pipe.conf is not a regular file; not read")
}

func TestOpenRegularRefusesFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Fatal(err)
	}
	src := readInclude(p, 0)
	if src.file != nil || src.sev != Warning {
		t.Errorf("got %+v", src)
	}
}
