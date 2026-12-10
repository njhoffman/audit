package cmd

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/njhoffman/audit/internal/core"
	"github.com/njhoffman/audit/internal/progress"
)

func TestPromptEndsOnInterrupt(t *testing.T) {
	a := newApp(io.Discard, io.Discard)
	r, w := io.Pipe()
	a.in = r
	stop := make(chan struct{})
	a.interrupted = stop
	time.AfterFunc(20*time.Millisecond, func() { close(stop) })
	if ok, err := a.askYesNo("sure?"); ok || !errors.Is(err, context.Canceled) {
		t.Errorf("Ctrl-C: %t %v", ok, err)
	}
	// What is typed next answers the next prompt, whole.
	a.interrupted = nil
	go func() { _, _ = io.WriteString(w, "y\nno\nyes"); _ = w.Close() }()
	for i, want := range []bool{true, false, true, false} {
		if ok, err := a.askYesNo("sure?"); ok != want || err != nil {
			t.Errorf("answer %d: %t %v", i, ok, err)
		}
	}
}

// Ctrl-C cancels audit, except while an interface is up: it then belongs
// to the program that has the terminal.
func TestSignalContext(t *testing.T) {
	a := newApp(io.Discard, io.Discard)
	ctx, stop := a.signalContext(context.Background())
	defer stop()
	send := func(sig syscall.Signal) {
		if err := syscall.Kill(os.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
	}
	a.uiRuns.Store(true)
	send(syscall.SIGINT)
	select {
	case <-ctx.Done():
		t.Fatal("Ctrl-C under an action closes the dashboard")
	case <-time.After(100 * time.Millisecond):
	}
	a.uiRuns.Store(false)
	send(syscall.SIGINT)
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Ctrl-C is ignored")
	}
}

func TestSelfArgs(t *testing.T) {
	cfgHome, _ := env(t)
	a, _, _ := loadedApp(t)
	if got := a.selfArgs(); len(got) != 0 {
		t.Errorf("no flags: %v", got)
	}
	a.flags.config, a.flags.aiProvider, a.flags.noColor = filepath.Join(cfgHome, "audit.yaml"), "codex", true
	b := tuiBackend{a: a}
	want := " -c " + filepath.Join(cfgHome, "audit.yaml") + " -I codex -n "
	update, err := b.UpdateSession(t.Context(), []string{"gh:x"})
	if err != nil || !strings.HasSuffix(strings.Join(update.Args, " "), want+"packages update gh:x") {
		t.Errorf("update: %v %v", update, err)
	}
	action, err := b.ActionSession(t.Context(), "files")
	if err != nil || !strings.Contains(strings.Join(action.Args, " "), want+"files clean") {
		t.Errorf("action: %v %v", action, err)
	}
	if self := strings.Join(a.fzfInterface().Self, " ") + " "; !strings.HasSuffix(self, want) {
		t.Errorf("fzf: %s", self)
	}
}

// A prompt someone left open holds a command's lock: an unattended rescan
// skips it.
func TestUnattendedRescanSkipsLocked(t *testing.T) {
	env(t)
	old := lockWait
	lockWait = 50 * time.Millisecond
	t.Cleanup(func() { lockWait = old })
	other, _, _ := loadedApp(t)
	_, release, err := other.engine.Lock(t.Context(), "system", progress.Nop)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	f := &fakeScans{}
	r := runArgsWith(t, f.setup, "-r", "-O", "system,repos")
	if r.e != nil || !strings.Contains(r.err, "system: skipped: "+core.ErrLocked.Error()) {
		t.Errorf("%v\n%s", r.e, r.err)
	}
	if got := f.scanned(); strings.Join(got, ",") != "repos" {
		t.Errorf("scanned %v", got)
	}
}
