package files

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// procRoot and unitDirs are where running programs and systemd units are
// looked up; tests replace them.
var (
	procRoot = "/proc"
	unitDirs = func(home string) []string {
		return []string{filepath.Join(home, ".config", "systemd", "user"), "/etc/systemd/system", "/etc/systemd/user"}
	}
)

// lastUsed is when the project around a build directory last showed
// activity. The directory's own mtime only moves when one of its children
// is added or removed, so a venv or target/ in daily use looks old by
// itself: the project's files, its git log and the build's own records
// count too. The search stops at the first sign of use after since.
func lastUsed(ctx context.Context, b BuildDir, since time.Time) time.Time {
	latest := b.ModTime
	see := func(t time.Time) bool {
		if t.After(latest) {
			latest = t
		}
		return latest.After(since)
	}
	mtime := func(p string) bool {
		info, err := os.Lstat(p)
		return err == nil && see(info.ModTime())
	}
	// What builds and installs rewrite inside the directory.
	marks := []string{".package-lock.json", ".modules.yaml", ".yarn-integrity", "bin", "CACHEDIR.TAG", ".rustc_info.json",
		"pyvenv.cfg"}
	for _, pat := range []string{"*/.fingerprint", "*/deps", "*/incremental", "lib/python*/site-packages", "buildOutputCleanup"} {
		ms, _ := filepath.Glob(filepath.Join(b.Path, pat))
		for _, m := range ms {
			if mtime(m) {
				return latest
			}
		}
	}
	for _, m := range marks {
		if mtime(filepath.Join(b.Path, m)) {
			return latest
		}
	}
	// Python reads pyvenv.cfg at every start in the venv, so its access time
	// (updated at least daily under relatime) dates the last run.
	if info, err := os.Stat(filepath.Join(b.Path, "pyvenv.cfg")); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && see(time.Unix(st.Atim.Unix())) {
			return latest
		}
	}
	project := filepath.Dir(b.Path)
	for _, g := range []string{".git/logs/HEAD", ".git/index"} {
		if mtime(filepath.Join(project, g)) {
			return latest
		}
	}
	_ = filepath.WalkDir(project, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil {
			// Unknown: say it is in use rather than idle.
			latest = time.Now()
			return filepath.SkipAll
		}
		if e.IsDir() {
			if _, build := buildMarkers[e.Name()]; p != project && (build || e.Name() == ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		if info, err := e.Info(); err == nil && see(info.ModTime()) {
			return filepath.SkipAll
		}
		return nil
	})
	return latest
}

// runningUsers finds what runs from a build directory: the command lines of
// running processes and the text of systemd units, read once.
type runningUsers struct{ procs, units []string }

func findRunning(home string) runningUsers {
	var r runningUsers
	ps, _ := filepath.Glob(filepath.Join(procRoot, "[0-9]*"))
	for _, p := range ps {
		text := ""
		for _, n := range []string{"cmdline", "environ"} {
			if b, err := os.ReadFile(filepath.Join(p, n)); err == nil { // #nosec G304 -- the process table
				text += "\x00" + string(b)
			}
		}
		for _, n := range []string{"exe", "cwd"} {
			if l, err := os.Readlink(filepath.Join(p, n)); err == nil {
				text += "\x00" + l
			}
		}
		r.procs = append(r.procs, text+"\x00")
	}
	for _, d := range unitDirs(home) {
		for _, pat := range []string{"*.service", "*.service.d/*.conf"} {
			us, _ := filepath.Glob(filepath.Join(d, pat))
			for _, u := range us {
				if b, err := os.ReadFile(u); err == nil { // #nosec G304 -- systemd unit files
					// %h is home in user units.
					r.units = append(r.units, strings.ReplaceAll(string(b), "%h", home))
				}
			}
		}
	}
	return r
}

// uses says what runs from p, "" when nothing does.
func (r runningUsers) uses(p string) string {
	for _, t := range r.procs {
		if strings.Contains(t, p+"/") || strings.Contains(t, p+"\x00") || strings.Contains(t, p+":") {
			return "a running program uses it"
		}
	}
	for _, t := range r.units {
		if strings.Contains(t, p+"/") {
			return "a systemd unit uses it"
		}
	}
	return ""
}

// isCore reports whether p is a core dump: an ELF file of type core, not
// just a file with the name.
func isCore(p string) bool {
	f, err := os.Open(p) // #nosec G304 -- a file under the scanned roots
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	var h [18]byte
	if _, err := io.ReadFull(f, h[:]); err != nil || string(h[:4]) != elf.ELFMAG {
		return false
	}
	var order binary.ByteOrder = binary.LittleEndian
	if elf.Data(h[elf.EI_DATA]) == elf.ELFDATA2MSB {
		order = binary.BigEndian
	}
	return elf.Type(order.Uint16(h[16:])) == elf.ET_CORE
}

// regenerable are ~/.cache directories known to be rebuilt by their
// program; anything else there may hold downloads, models or history.
var regenerable = map[string]bool{}

func init() {
	for _, n := range []string{"pip", "uv", "go-build", "thumbnails", "mozilla", "google-chrome", "google-chrome-beta",
		"google-chrome-unstable", "chromium", "BraveSoftware", "microsoft-edge", "vivaldi", "yarn", "pnpm", "npm", "node",
		"node-gyp", "typescript", "deno", "electron", "electron-builder", "fontconfig", "mesa_shader_cache",
		"mesa_shader_cache_db", "nvidia", "ccache", "sccache", "golangci-lint", "gopls", "goimports", "staticcheck",
		"mypy", "ruff", "black", "gstreamer-1.0", "spotify", "vscode-cpptools", "Homebrew", "composer", "pip-tools",
		"tracker3", "gnome-software", "flatpak", "bazel", "bazelisk", "zig", "nix", "coursier", "helm", "trivy", "gem"} {
		regenerable[n] = true
	}
}

// Regenerable reports whether a cache with no cleaner of its own may be
// deleted outright. Children of ~/.cache must be known ones; the other tool
// caches audit lists are.
func Regenerable(p, home string) bool {
	return filepath.Dir(p) != filepath.Join(home, ".cache") || regenerable[filepath.Base(p)]
}
