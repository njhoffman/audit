package files

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLastUsed(t *testing.T) {
	old := time.Now().Add(-400 * 24 * time.Hour).Truncate(time.Second)
	since := time.Now().Add(-90 * 24 * time.Hour)
	for name, recent := range map[string]string{"source": "src/deep/main.rs", "git": ".git/logs/HEAD",
		"build": "target/debug/.fingerprint", "": ""} {
		proj := t.TempDir()
		target := filepath.Join(proj, "target")
		put(t, filepath.Join(proj, "Cargo.toml"), 1, old)
		put(t, filepath.Join(target, "debug/.fingerprint/x"), 1, old)
		if recent != "" && name != "build" {
			put(t, filepath.Join(proj, recent), 1, time.Time{})
		}
		for _, d := range []string{"debug", "debug/.fingerprint", ""} {
			if name != "build" || d == "" {
				touchDir(t, filepath.Join(target, d), old)
			}
		}
		used := lastUsed(t.Context(), BuildDir{Path: target, ModTime: old}, since).After(since)
		if used != (recent != "") {
			t.Errorf("%q: in use %t", name, used)
		}
	}
}

func TestLastUsedVenv(t *testing.T) {
	old := time.Now().Add(-400 * 24 * time.Hour)
	venv := filepath.Join(t.TempDir(), ".venv")
	cfg := filepath.Join(venv, "pyvenv.cfg")
	put(t, cfg, 1, old)
	touchDir(t, venv, old)
	since := time.Now().Add(-90 * 24 * time.Hour)
	if lastUsed(t.Context(), BuildDir{Path: venv, ModTime: old}, since).After(since) {
		t.Error("an untouched venv is idle")
	}
	if err := os.Chtimes(cfg, time.Now(), old); err != nil { // python read it
		t.Fatal(err)
	}
	if !lastUsed(t.Context(), BuildDir{Path: venv, ModTime: old}, since).After(since) {
		t.Error("a venv python started in is in use")
	}
}

func TestRunningUsers(t *testing.T) {
	home := t.TempDir()
	oldProc, oldUnits := procRoot, unitDirs
	procRoot = filepath.Join(home, "proc")
	unitDirs = func(string) []string { return []string{filepath.Join(home, "units")} }
	t.Cleanup(func() { procRoot, unitDirs = oldProc, oldUnits })
	write := func(rel, body string) {
		put(t, filepath.Join(home, rel), 0, time.Time{})
		if err := os.WriteFile(filepath.Join(home, rel), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("proc/12/cmdline", home+"/a/.venv/bin/python\x00-m\x00srv\x00")
	write("proc/13/environ", "VIRTUAL_ENV="+home+"/b/.venv\x00X=1\x00")
	write("units/c.service", "ExecStart=%h/c/.venv/bin/x\n")
	r := findRunning(home)
	for p, want := range map[string]string{"a": "program", "b": "program", "c": "unit", "d": ""} {
		got := r.uses(filepath.Join(home, p, ".venv"))
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
	// The plan checks again.
	venv := filepath.Join(home, "a/.venv")
	put(t, filepath.Join(venv, "x"), 1, time.Time{})
	plan := PlanClean(Data{Build: []BuildDir{{Path: venv, Bytes: 1}}, Cores: []File{{Path: filepath.Join(venv, "x")}}},
		CleanOptions{Categories: DefaultCategories, Home: home, Roots: []string{home}})
	if len(plan.Items) != 2 || plan.Items[0].Skip == "" || plan.Items[1].Skip != "not a core dump" {
		t.Errorf("plan: %+v", plan.Items)
	}
}
