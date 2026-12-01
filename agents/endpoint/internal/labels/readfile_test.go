package labels

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	// a missing file and a directory carry no label
	if r := ReadFile(filepath.Join(dir, "missing"), MaxFileBytes); r.Kind != KindNone {
		t.Errorf("missing: %+v", r)
	}
	if r := ReadFile(dir, MaxFileBytes); r.Kind != KindNone {
		t.Errorf("directory: %+v", r)
	}
	// a file over the bound is unreadable, decided by the unreadable fallback
	big := filepath.Join(dir, "big.pdf")
	if err := os.WriteFile(big, make([]byte, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := ReadFile(big, 32); r.Kind != KindUnreadable {
		t.Errorf("over the bound: %+v", r)
	}
	if r := ReadFile(big, 64); r.Kind != KindNone {
		t.Errorf("within the bound, no label: %+v", r)
	}
}
