//go:build unix

package labels

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A named pipe is never opened: opening one blocks until a writer appears, and the hook must not hang.
func TestReadFileNeverOpensAPipe(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan Read, 1)
	go func() { done <- ReadFile(fifo, MaxFileBytes) }()
	select {
	case r := <-done:
		if r.Kind != KindNone {
			t.Errorf("pipe: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFile blocked on a named pipe")
	}
}
