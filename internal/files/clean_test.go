package files

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/njhoffman/audit/internal/packages"
)

func TestPlanClean(t *testing.T) {
	home := t.TempDir()
	mk := func(rel string) string {
		p := filepath.Join(home, rel)
		put(t, filepath.Join(p, "x"), 10, time.Time{})
		return p
	}
	known := mk(".cache/nvidia")
	nm, cache, orphan := mk("proj/node_modules"), mk(".cache/big"), mk(".local/share/gone")
	dl := filepath.Join(home, "Downloads/old.iso")
	put(t, dl, 10, time.Time{})
	a, b := filepath.Join(home, "a.mkv"), filepath.Join(home, "b.mkv")
	put(t, a, 10, time.Time{})
	put(t, b, 10, time.Time{})
	d := Data{
		Caches: []Cache{
			{Name: "uv", Path: filepath.Join(home, ".cache/uv"), Bytes: 500 * mb, Command: []string{"uv", "cache", "clean"}},
			{Name: "apt archives", Path: "/var/cache/apt/archives", Bytes: 300 * mb, Command: []string{"apt-get", "clean"}, Root: true},
			{Name: "~/.cache/big", Path: cache, Bytes: 400 * mb},
			{Name: "~/.cache/nvidia", Path: known, Bytes: 400 * mb},
			{Name: "docker", Bytes: 400 * mb, Command: []string{"docker", "system", "prune", "-f"}}, // an older scan's
			{Name: "tiny", Path: cache, Bytes: 1},
		},
		Build:     []BuildDir{{Path: nm, Bytes: 100 * mb}, {Path: filepath.Join(home, "gone/node_modules"), Bytes: 1}},
		Orphans:   []Orphan{{Path: orphan, Bytes: 60 * mb}},
		Downloads: []File{{Path: dl, Bytes: 10}},
		Dups:      []Dup{{Bytes: 10, Paths: []string{a, b}}},
		Trash:     5 << 30, TrashPath: filepath.Join(home, ".local/share/Trash"),
	}
	o := CleanOptions{Categories: DefaultCategories, Home: home, Roots: []string{home}, CacheMinMB: 200}
	got := map[string]string{}
	for _, it := range PlanClean(d, o).Items {
		v := strings.Join(it.Command, " ")
		if it.Skip != "" {
			v = "skip: " + it.Skip
		}
		got[it.Manager+" "+strings.TrimPrefix(it.Name, home)] = v
	}
	want := map[string]string{
		"cache /.cache/uv":              "uv cache clean",
		"cache /var/cache/apt/archives": "sudo -n apt-get clean",
		"cache /.cache/nvidia":          "rm -rf -- " + known,
		"build /proj/node_modules":      "rm -rf -- " + nm,
		"build /gone/node_modules":      "skip: gone, or outside files.roots",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("default plan:\n%v\nwant\n%v", got, want)
	}

	o.Categories = Categories
	plan := PlanClean(d, o)
	byCat := map[string][]string{}
	for _, it := range plan.Items {
		byCat[it.Manager] = append(byCat[it.Manager], strings.Join(it.Command, " "))
	}
	if !reflect.DeepEqual(byCat[CatDuplicates], []string{"gio trash -- " + b}) || byCat[CatTrash][0] != "gio trash --empty" ||
		!reflect.DeepEqual(byCat[CatAppCache], []string{"gio trash -- " + cache}) ||
		byCat[CatOrphaned][0] != "gio trash -- "+orphan || byCat[CatDownloads][0] != "gio trash -- "+dl {
		t.Errorf("user files go to the trash, the first duplicate stays: %v", byCat)
	}
	if first := plan.Items[0]; first.Manager != CatTrash {
		t.Errorf("the trash is emptied before anything is moved into it: first step %s %v", first.Manager, first.Command)
	}
	o.Paths = []string{filepath.Join(home, "proj")}
	if plan := PlanClean(d, o); len(plan.Items) != 1 || plan.Items[0].Name != nm {
		t.Errorf("paths limit the plan: %+v", plan.Items)
	}
	if (CleanOptions{Home: home, Roots: []string{home}}).Safe(home) || (CleanOptions{Home: home, Roots: []string{home}}).Safe("/etc") {
		t.Error("home and outside paths are never safe")
	}
}

func TestVerifyCleanAndCategories(t *testing.T) {
	dir := t.TempDir()
	still := filepath.Join(dir, "still")
	if err := os.WriteFile(still, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rs := []packages.UpdateResult{
		{Kind: KindClean, ID: filepath.Join(dir, "gone"), Command: "rm -rf -- x", Status: packages.UpdateOK, Latest: "removed"},
		{Kind: KindClean, ID: still, Command: "gio trash -- " + still, Status: packages.UpdateOK},
		{Kind: KindClean, ID: "uv", Command: "uv cache clean", Status: packages.UpdateOK, Latest: "cleared by uv"},
	}
	VerifyClean(rs)
	if rs[0].Status != packages.UpdateOK || rs[1].Status != packages.UpdateFailed || rs[2].To != "cleared by uv" {
		t.Errorf("verify: %+v", rs)
	}
	if c, err := ParseCategories(nil); err != nil || !reflect.DeepEqual(c, DefaultCategories) {
		t.Errorf("default: %v %v", c, err)
	}
	if c, _ := ParseCategories([]string{"ALL"}); len(c) != len(Categories) {
		t.Errorf("all: %v", c)
	}
	if _, err := ParseCategories([]string{"everything"}); err == nil {
		t.Error("unknown category")
	}
}

func TestPlanCleanRechecksSavedScan(t *testing.T) {
	home := t.TempDir()
	keep, same, edited := filepath.Join(home, "a.iso"), filepath.Join(home, "b.iso"), filepath.Join(home, "c.iso")
	for _, p := range []string{keep, same, edited} {
		put(t, p, 64, time.Time{})
	}
	if err := os.WriteFile(edited, []byte(strings.Repeat("z", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	busy := filepath.Join(home, "busy/node_modules")
	idle := filepath.Join(home, "idle/node_modules")
	put(t, filepath.Join(busy, "x"), 1, time.Time{})
	put(t, filepath.Join(idle, "x"), 1, time.Time{})
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(busy, past, past); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(busy, "new"), 1, time.Time{}) // a new install since the scan
	idleInfo, err := os.Stat(idle)
	if err != nil {
		t.Fatal(err)
	}
	d := Data{
		Dups:  []Dup{{Bytes: 64, Paths: []string{keep, same, edited}}},
		Build: []BuildDir{{Path: busy, Bytes: 1, ModTime: past}, {Path: idle, Bytes: 1, ModTime: idleInfo.ModTime()}},
	}
	o := CleanOptions{Categories: []string{CatDuplicates, CatBuild}, Home: home, Roots: []string{home}}
	skips := func() map[string]string {
		out := map[string]string{}
		for _, it := range PlanClean(d, o).Items {
			out[it.Name] = it.Skip
		}
		return out
	}
	got := skips()
	if got[same] != "" || !strings.Contains(got[edited], "no longer identical") {
		t.Errorf("duplicates are re-hashed: %v", got)
	}
	if !strings.Contains(got[busy], "changed since the scan") || got[idle] != "" {
		t.Errorf("a build dir used since the scan is skipped, an idle one kept: %v", got)
	}
	if err := os.Remove(same); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(keep, same); err != nil {
		t.Fatal(err)
	}
	if got := skips(); !strings.Contains(got[same], "hard link") {
		t.Errorf("a hard link frees nothing: %v", got)
	}
	if err := os.Remove(keep); err != nil {
		t.Fatal(err)
	}
	if got := skips(); !strings.Contains(got[same], "kept copy") {
		t.Errorf("without the kept copy no other copy is trashed: %v", got)
	}
}

func TestSafeResolvesSymlinkedParents(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	put(t, filepath.Join(outside, "victim"), 1, time.Time{})
	put(t, filepath.Join(home, "proj/inside"), 1, time.Time{})
	if err := os.Symlink(outside, filepath.Join(home, "proj/link")); err != nil {
		t.Fatal(err)
	}
	o := CleanOptions{Home: home, Roots: []string{filepath.Join(home, "proj")}}
	if o.Safe(filepath.Join(home, "proj/link/victim")) {
		t.Error("a target reached through a symlink out of the roots is not safe")
	}
	if !o.Safe(filepath.Join(home, "proj/inside")) || !o.Safe(filepath.Join(home, "proj/link")) {
		t.Error("a target inside the roots, or the link itself, is safe")
	}
}

// What a scan calls duplicates, a plan made from it trashes: sizes that
// are no multiple of a disk block included.
func TestDuplicatesScanThenPlan(t *testing.T) {
	home := t.TempDir()
	body := []byte(strings.Repeat("0123456789", 12_345))
	var paths []string
	for _, n := range []string{"a.mkv", "b.mkv"} {
		p := filepath.Join(home, n)
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	if err := os.Link(paths[0], filepath.Join(home, "c.mkv")); err != nil {
		t.Fatal(err)
	}
	tr := Walk(ctx, WalkOptions{Roots: []string{home}, DupMin: 1000})
	dups, _ := duplicates(ctx, tr.BySize, 1<<30)
	if len(dups) != 1 || len(dups[0].Paths) != 2 {
		t.Fatalf("two files, a third name for one: %+v", dups)
	}
	plan := PlanClean(Data{Dups: dups}, CleanOptions{Categories: []string{CatDuplicates}, Home: home, Roots: []string{home}})
	if len(plan.Items) != 1 || plan.Items[0].Skip != "" {
		t.Errorf("the copy is trashed: %+v", plan.Items)
	}
}
