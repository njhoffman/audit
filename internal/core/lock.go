package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/njhoffman/audit/internal/progress"
)

// lockPoll is how often a scan waiting for another one of its command
// tries the lock again.
var lockPoll = 250 * time.Millisecond

// ErrLocked is another audit process holding a command's lock for longer
// than Engine.LockWait.
var ErrLocked = errors.New("another audit scan or action is using it")

// lockCommand takes the scan lock of command under dir, waiting while
// another audit process scans the same command (the schedule timer and a
// scan from the terminal, say), so the two do not both do the full work
// and reconcile the tasks from what each read before the other saved. The
// lock is a flock, released when the process exits however it ends. While
// it waits, rep says so; ctx ends the wait, and so does a limit (0 is
// none), with ErrLocked. It returns the release.
func lockCommand(ctx context.Context, dir, command string, limit time.Duration, rep progress.Reporter) (func(), error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("scan lock: %w", err)
	}
	path := filepath.Join(dir, command+".lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- a fixed name in audit's own directory
	if err != nil {
		return nil, fmt.Errorf("scan lock: %w", err)
	}
	fd := int(f.Fd()) // #nosec G115 -- fd fits in int
	waiting := false
	var expired <-chan time.Time
	if limit > 0 {
		timer := time.NewTimer(limit)
		defer timer.Stop()
		expired = timer.C
	}
	for {
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = f.Close()
			return nil, fmt.Errorf("scan lock %s: %w", path, err)
		}
		if !waiting {
			waiting = true
			rep.Phase("waiting for another audit "+command+" scan or action to finish", 0)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctx.Err()
		case <-expired:
			_ = f.Close()
			return nil, ErrLocked
		case <-time.After(lockPoll):
		}
	}
	return func() {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// heldLocks is the context key of the commands whose lock an action holds.
type heldLocks struct{}

// held reports whether ctx carries command's lock, taken by Lock.
func held(ctx context.Context, command string) bool {
	h, _ := ctx.Value(heldLocks{}).(map[string]bool)
	return h[command]
}

// Lock takes command's scan lock for an action that plans, applies and
// rescans (packages update, repos sync, the cleanups), so another audit
// process neither scans the command nor runs an action on it meanwhile.
// Execute under the returned context reuses the lock instead of waiting
// for it: a second flock in this process would wait on the first. Without
// a LockDir it takes none.
func (e *Engine) Lock(ctx context.Context, command string, rep progress.Reporter) (context.Context, func(), error) {
	if e.LockDir == "" || held(ctx, command) {
		return ctx, func() {}, nil
	}
	if rep == nil {
		rep = progress.Nop
	}
	unlock, err := lockCommand(ctx, e.LockDir, command, e.LockWait, rep)
	if err != nil {
		return ctx, nil, err
	}
	h := map[string]bool{command: true}
	if old, ok := ctx.Value(heldLocks{}).(map[string]bool); ok {
		for k := range old {
			h[k] = true
		}
	}
	return context.WithValue(ctx, heldLocks{}, h), unlock, nil
}
