package files

import (
	"strings"
	"testing"

	"github.com/njhoffman/audit/internal/scan/storage"
)

func TestCacheTip(t *testing.T) {
	oldMounts, oldStatfs := readMounts, storage.Statfs
	t.Cleanup(func() { readMounts, storage.Statfs = oldMounts, oldStatfs })
	mounts := "/dev/a / ext4 rw 0 0\n/dev/b /mnt/data ext4 rw 0 0\n/dev/c /mnt/usb exfat rw 0 0\n/dev/d /mnt/ro xfs ro 0 0\n"
	readMounts = func() string { return mounts }
	const gb = 1 << 30
	home := storage.Usage{Total: 100 * gb, Free: 10 * gb, Avail: 10 * gb}
	storage.Statfs = func(p string) (storage.Usage, error) {
		if p == "/home/me" || p == "/" {
			return home, nil
		}
		return storage.Usage{Total: 1000 * gb, Free: 900 * gb, Avail: 900 * gb}, nil
	}
	d := &Data{Caches: []Cache{{Path: "/home/me/.cache/uv", Bytes: 6 * gb}, {Path: "/var/cache/apt", Bytes: 50 * gb}, {Path: "/home/me/.cache/x", Bytes: 1}}}
	fs := cacheTip(d, "/home/me")
	if len(fs) != 1 || !fs[0].IsTip() || !strings.Contains(fs[0].Message, "/mnt/data has 900") || len(fs[0].Details) != 1 {
		t.Fatalf("%+v", fs)
	}
	home.Free, home.Avail = 50*gb, 50*gb
	if fs := cacheTip(d, "/home/me"); fs != nil {
		t.Errorf("plenty of room: %+v", fs)
	}
	home.Free, home.Avail = 10*gb, 10*gb
	mounts = "/dev/a / ext4 rw 0 0\n/dev/c /mnt/usb exfat rw 0 0\n"
	if fs := cacheTip(d, "/home/me"); fs != nil {
		t.Errorf("nowhere to go: %+v", fs)
	}
	mounts = "/dev/a / ext4 rw 0 0\n/dev/b /mnt/data ext4 rw 0 0\n"
	d.Caches[0].Bytes = gb
	if fs := cacheTip(d, "/home/me"); fs != nil {
		t.Errorf("small caches: %+v", fs)
	}
}
