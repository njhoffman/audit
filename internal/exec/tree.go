package exec

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// proc is one process; its start time tells it from a later process that
// got the same id.
type proc struct {
	pid   int
	start string
}

// stat reads a process's parent and start time from /proc.
func stat(pid int) (ppid int, start string, ok bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, "", false
	}
	// The command name, in parentheses, may hold anything.
	_, rest, found := cutLast(string(b), ") ")
	f := strings.Fields(rest)
	if !found || len(f) < 20 || f[0] == "Z" {
		return 0, "", false
	}
	ppid, err = strconv.Atoi(f[1])
	return ppid, f[19], err == nil
}

func cutLast(s, sep string) (before, after string, ok bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// descendants are the running processes pid started, and those they did.
func descendants(pid int) []proc {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	children := map[int][]proc{}
	for _, e := range entries {
		id, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if ppid, start, ok := stat(id); ok {
			children[ppid] = append(children[ppid], proc{id, start})
		}
	}
	var out []proc
	queue := []int{pid}
	for len(queue) > 0 {
		next := children[queue[0]]
		queue = queue[1:]
		for _, p := range next {
			out = append(out, p)
			queue = append(queue, p.pid)
		}
	}
	return out
}

func (p proc) running() bool {
	_, start, ok := stat(p.pid)
	return ok && start == p.start
}

func (p proc) signal(sig syscall.Signal) {
	if p.running() {
		_ = syscall.Kill(p.pid, sig)
	}
}

// killRest waits for the processes to end until the deadline, then kills
// the ones left.
func killRest(ps []proc, deadline time.Time) {
	for {
		left := ps[:0]
		for _, p := range ps {
			if p.running() {
				left = append(left, p)
			}
		}
		ps = left
		if len(ps) == 0 {
			return
		}
		if !time.Now().Before(deadline) {
			for _, p := range ps {
				p.signal(syscall.SIGKILL)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}
