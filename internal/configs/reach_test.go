package configs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReachable(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		root, mid, file os.FileMode
		want            bool
	}{
		{0o755, 0o755, 0o644, true},
		{0o755, 0o711, 0o644, true},  // traversable is enough
		{0o755, 0o750, 0o644, false}, // a closed directory on the way
		{0o700, 0o755, 0o644, false},
		{0o755, 0o755, 0o640, false}, // the user's own group
	} {
		for path, m := range map[string]os.FileMode{root: tc.root, filepath.Dir(dir): tc.mid, dir: 0o755, p: tc.file} {
			if err := os.Chmod(path, m); err != nil {
				t.Fatal(err)
			}
		}
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := reachable(p, info, root); got != tc.want {
			t.Errorf("%o/%o/%o: %t", tc.root, tc.mid, tc.file, got)
		}
	}
}
