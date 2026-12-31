//go:build unix

package lint

import (
	"os"
	"syscall"
)

// openRegular opens p for reading without blocking on a FIFO or device, and
// refuses anything that isn't a regular file once open, so a file swapped
// after it was checked can't block the run.
func openRegular(p string) (*os.File, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, errNotRegular
	}
	return f, nil
}
