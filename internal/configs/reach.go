package configs

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// readableByOthers reports whether another user can read the file at p:
// its own mode allows it, and so does every directory above it. Tests
// replace it, since a temporary directory is closed to others.
var readableByOthers = func(p string, info fs.FileInfo) bool { return reachable(p, info, "/") }

// reachable is readableByOthers with the directories checked up to root.
// The group only counts when it is not the user's own.
func reachable(p string, info fs.FileInfo, root string) bool {
	other, group := info.Mode().Perm()&0o004 != 0, info.Mode().Perm()&0o040 != 0 && foreignGroup(info)
	for dir := filepath.Dir(p); other || group; dir = filepath.Dir(dir) {
		st, err := os.Stat(dir)
		if err != nil {
			return false
		}
		m := st.Mode().Perm()
		other = other && m&0o001 != 0
		group = group && (m&0o001 != 0 || m&0o010 != 0 && foreignGroup(st))
		if dir == root || dir == filepath.Dir(dir) {
			break
		}
	}
	return other || group
}

func foreignGroup(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Gid) != os.Getgid()
}
