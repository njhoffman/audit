package files

import (
	"fmt"
	"os"
	"strings"

	"github.com/njhoffman/audit/internal/finding"
	"github.com/njhoffman/audit/internal/scan/storage"
)

const (
	// cacheTipFull is how full home's filesystem is when moving caches off
	// it is worth suggesting, and cacheTipBytes how large they must be.
	cacheTipFull  = 80
	cacheTipBytes = 5 << 30
)

// readMounts is replaced by tests.
var readMounts = func() string {
	b, _ := os.ReadFile("/proc/self/mounts")
	return string(b)
}

// cacheTip suggests keeping large tool caches on another disk when home's
// is nearly full and one has plenty of room.
func cacheTip(d *Data, home string) []finding.Finding {
	var total int64
	var details []string
	for _, c := range d.Caches {
		if c.Bytes >= cacheTipBytes/10 && strings.HasPrefix(c.Path, home+"/") {
			total += c.Bytes
			details = append(details, fmt.Sprintf("%s  %s", Human(c.Bytes), shortHome(c.Path, home)))
		}
	}
	if total < cacheTipBytes {
		return nil
	}
	var own storage.Mount
	mounts := storage.ParseMounts(readMounts())
	for _, m := range mounts {
		if (m.Point == "/" || home == m.Point || strings.HasPrefix(home, m.Point+"/")) && len(m.Point) > len(own.Point) {
			own = m
		}
	}
	u, err := storage.Statfs(home)
	if err != nil || own.Point == "" || u.Total == 0 {
		return nil
	}
	used := u.Total - u.Free
	if used*100 < cacheTipFull*(used+u.Avail) {
		return nil
	}
	var best storage.Mount
	var room uint64
	for _, m := range mounts {
		switch m.Type {
		case "ext4", "xfs", "btrfs", "zfs", "f2fs", "bcachefs":
		default:
			continue // no hard links or permissions, or foreign
		}
		if m.ReadOnly || m.Device == own.Device {
			continue
		}
		if x, err := storage.Statfs(m.Point); err == nil && x.Avail > room {
			best, room = m, x.Avail
		}
	}
	if room < uint64(total)*4 { // #nosec G115 -- sizes are positive
		return nil
	}
	return []finding.Finding{{Command: Command, Check: "tip.cache_location", Kind: finding.Tip, Severity: finding.Info, Subject: own.Point,
		Message: fmt.Sprintf("%s of caches are on %s, which is nearly full; %s has %s free", Human(total), own.Point, best.Point,
			Human(int64(room))), // #nosec G115 -- below 8 EB
		Details: details,
		Hint:    "Most tools take another place: UV_CACHE_DIR, PIP_CACHE_DIR, GOCACHE, npm config set cache, pnpm config set store-dir."}}
}
