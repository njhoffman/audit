package exec

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func writeExe(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func testEnv(t *testing.T, path ...string) *Env {
	home := t.TempDir()
	e := &Env{Vars: map[string]string{"PATH": strings.Join(path, ":")}, Home: home}
	e.Runner = NewOSRunner(e)
	return e
}

func TestWhichAllOrderAndDedupe(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	writeExe(t, filepath.Join(a, "tool"), "#!/bin/sh\n")
	writeExe(t, filepath.Join(b, "tool"), "#!/bin/sh\n")
	if err := os.WriteFile(filepath.Join(b, "plain"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	e := testEnv(t, b, a, b+"/", "")
	got := e.WhichAll("tool")
	want := []string{filepath.Join(b, "tool"), filepath.Join(a, "tool")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("WhichAll = %v want %v", got, want)
	}
	if e.Which("plain") != "" {
		t.Error("non-executable file must not resolve")
	}
	if e.Which("absent") != "" {
		t.Error("absent command must not resolve")
	}
}

func TestOSRunnerCapturesAndUnsets(t *testing.T) {
	dir := t.TempDir()
	writeExe(t, filepath.Join(dir, "show"), "#!/bin/sh\necho \"out:$FOO:$(pwd)\"\necho err >&2\nexit 3\n")
	e := testEnv(t, dir, "/usr/bin", "/bin")
	e.Vars["FOO"] = "bar"
	res := e.Run(context.Background(), "show", nil, Options{})
	if res.Code != 3 || res.Stdout != "out:bar:"+e.Home+"\n" || res.Stderr != "err\n" {
		t.Errorf("unexpected result %+v", res)
	}
	res = e.Run(context.Background(), "show", nil, Options{Unset: []string{"FOO"}})
	if !strings.HasPrefix(res.Stdout, "out::") {
		t.Errorf("FOO not unset: %q", res.Stdout)
	}
}

func TestWithVarsRebindsOSRunner(t *testing.T) {
	dir := t.TempDir()
	writeExe(t, filepath.Join(dir, "show"), "#!/bin/sh\necho \"$FOO\"\n")
	e := testEnv(t, "/usr/bin", "/bin")
	e.Vars["FOO"] = "old"
	n := e.WithVars(map[string]string{"PATH": dir + ":/usr/bin:/bin", "FOO": "new"})
	if res := n.Run(context.Background(), "show", nil, Options{}); res.Stdout != "new\n" {
		t.Errorf("new env should find show on its PATH and pass FOO=new, got %+v", res)
	}
	if res := e.Run(context.Background(), "show", nil, Options{}); res.Code != ExitNotFound {
		t.Errorf("original env must be unchanged, got %+v", res)
	}
	if n.Home != e.Home {
		t.Errorf("home %q, want %q", n.Home, e.Home)
	}

	f := &Fake{}
	e.Runner = f
	if e.WithVars(map[string]string{}).Runner != f {
		t.Error("a fake runner should be shared")
	}
}

func TestOSRunnerNotFoundAndTimeout(t *testing.T) {
	dir := t.TempDir()
	writeExe(t, filepath.Join(dir, "slow"), "#!/bin/sh\nexec sleep 5\n")
	e := testEnv(t, dir, "/usr/bin", "/bin")
	if res := e.Run(context.Background(), "nope-xyz", nil, Options{}); res.Code != ExitNotFound {
		t.Errorf("not found code = %d", res.Code)
	}
	start := time.Now()
	res := e.Run(context.Background(), "slow", nil, Options{Timeout: 100 * time.Millisecond})
	if res.Code != ExitTimeout {
		t.Errorf("timeout code = %d", res.Code)
	}
	if time.Since(start) > 3*time.Second {
		t.Error("timeout not enforced")
	}
}

func TestOSRunnerSignalAndCancel(t *testing.T) {
	dir := t.TempDir()
	writeExe(t, filepath.Join(dir, "crash"), "#!/bin/sh\nkill -SEGV $$\n")
	writeExe(t, filepath.Join(dir, "slow"), "#!/bin/sh\nexec sleep 5\n")
	e := testEnv(t, dir, "/usr/bin", "/bin")
	res := e.Run(context.Background(), "crash", nil, Options{})
	if res.Code != 128+11 || Describe(res.Code) != "killed by SIGSEGV" {
		t.Errorf("a signal death is not a timeout: code %d %q", res.Code, Describe(res.Code))
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	if res := e.Run(ctx, "slow", nil, Options{Timeout: 10 * time.Second}); res.Code != ExitCanceled || Describe(res.Code) != "interrupted" {
		t.Errorf("a canceled run: code %d", res.Code)
	}
}

func TestDescribe(t *testing.T) {
	for code, want := range map[int]string{0: "", 1: "", 2: "", ExitTimeout: "timed out", ExitNotFound: "command not found",
		ExitCanceled: "interrupted", 137: "killed by SIGKILL", 128 + 15: "killed by SIGTERM", 128 + 40: "killed by signal 40", 200: ""} {
		if got := Describe(code); got != want {
			t.Errorf("Describe(%d) = %q, want %q", code, got, want)
		}
	}
}

func TestOSRunnerStdinClosedByDefault(t *testing.T) {
	dir := t.TempDir()
	writeExe(t, filepath.Join(dir, "reader"), "#!/bin/sh\ncat\necho done\n")
	e := testEnv(t, dir, "/usr/bin", "/bin")
	res := e.Run(context.Background(), "reader", nil, Options{Timeout: 2 * time.Second})
	if res.Code != 0 || res.Stdout != "done\n" {
		t.Errorf("stdin not closed: %+v", res)
	}
	res = e.Run(context.Background(), "reader", nil, Options{Stdin: "hi\n"})
	if res.Stdout != "hi\ndone\n" {
		t.Errorf("stdin not passed: %q", res.Stdout)
	}
}

func TestExpandAndXDG(t *testing.T) {
	e := &Env{Vars: map[string]string{"FOO": "/f", "XDG_DATA_HOME": "/data"}, Home: "/h"}
	for in, want := range map[string]string{
		"~": "/h", "~/x": "/h/x", "$FOO/y": "/f/y", "${FOO}z": "/fz", "$HOME/a": "/h/a", "$NOPE/a": "/a",
	} {
		if got := e.Expand(in); got != want {
			t.Errorf("Expand(%q) = %q want %q", in, got, want)
		}
	}
	if e.XDG("XDG_DATA_HOME") != "/data" || e.XDG("XDG_CONFIG_HOME") != "/h/.config" {
		t.Error("XDG fallback wrong")
	}
}

func TestFakeLongestPrefix(t *testing.T) {
	f := &Fake{}
	f.AddOutput("generic", "uv")
	f.AddOutput("dir", "uv", "tool", "dir")
	ctx := context.Background()
	if r := f.Run(ctx, "uv", []string{"tool", "dir"}, Options{}); r.Stdout != "dir" {
		t.Errorf("got %q", r.Stdout)
	}
	if r := f.Run(ctx, "uv", []string{"tool", "list"}, Options{}); r.Stdout != "generic" {
		t.Errorf("got %q", r.Stdout)
	}
	if r := f.Run(ctx, "cargo", nil, Options{}); r.Code != ExitNotFound {
		t.Errorf("unmatched should be not found, got %d", r.Code)
	}
	if len(f.Calls) != 3 {
		t.Errorf("calls = %v", f.Calls)
	}
}

// A stopped command's children get SIGTERM too, time to clean up, and
// SIGKILL when they ignore it.
func TestOSRunnerStopsTheTree(t *testing.T) {
	dir := t.TempDir()
	writeExe(t, filepath.Join(dir, "install"), `#!/bin/sh
trap 'echo cleaned > "$1/parent"; exit 1' TERM
"$1/child" "$1" &
"$1/stubborn" "$1" &
wait
wait
`)
	writeExe(t, filepath.Join(dir, "child"), "#!/bin/sh\ntrap 'echo cleaned > \"$1/child.out\"; exit 1' TERM\necho $$ > \"$1/child.pid\"\nwhile :; do sleep 0.05; done\n")
	writeExe(t, filepath.Join(dir, "stubborn"), "#!/bin/sh\ntrap '' TERM\necho $$ > \"$1/stubborn.pid\"\nwhile :; do sleep 0.05; done\n")
	e := testEnv(t, dir, "/usr/bin", "/bin")
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for range 200 {
			a, _ := os.ReadFile(filepath.Join(dir, "child.pid"))
			b, _ := os.ReadFile(filepath.Join(dir, "stubborn.pid"))
			if len(a) > 0 && len(b) > 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
	}()
	res := e.Run(ctx, "install", []string{dir}, Options{Timeout: 20 * time.Second, Grace: 500 * time.Millisecond})
	if res.Code != ExitCanceled {
		t.Errorf("code %d", res.Code)
	}
	for _, f := range []string{"parent", "child.out"} {
		if b, _ := os.ReadFile(filepath.Join(dir, f)); strings.TrimSpace(string(b)) != "cleaned" {
			t.Errorf("%s was not told to stop: %q", f, b)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "stubborn.pid"))
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	for i := 0; ; i++ {
		if _, _, ok := stat(pid); !ok {
			break
		}
		if i == 100 {
			t.Fatal("the child that ignores SIGTERM is killed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
