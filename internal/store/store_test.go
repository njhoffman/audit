package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/njhoffman/audit/internal/finding"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/repos"
	"github.com/njhoffman/audit/internal/run"
	"github.com/njhoffman/audit/internal/todo"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "sub", "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

var ctx = context.Background()

func sampleRun(cmd string, at time.Time, fs ...finding.Finding) *run.Run {
	return &run.Run{
		Command: cmd, Host: "h", StartedAt: at.Add(-2 * time.Second), FinishedAt: at,
		Findings: fs, Stats: []run.Stat{{Name: "packages", Value: "3"}}, Data: json.RawMessage(`{"x":1}`),
	}
}

func TestRunRoundTrip(t *testing.T) {
	s := open(t)
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	r := sampleRun("packages", at,
		finding.Finding{Command: "packages", Check: "exe.conflict", Severity: finding.Warning, Kind: finding.Issue,
			Subject: "tsc", Message: "m", Hint: "h", Details: []string{"a", "b"}},
		finding.Finding{Command: "packages", Check: "exe.missing", Severity: finding.Error, Kind: finding.Issue, Subject: "x"},
	)
	r.Scope = "all"
	if err := s.SaveRun(ctx, r); err != nil {
		t.Fatal(err)
	}
	if r.ID == 0 {
		t.Fatal("ID not set")
	}
	if full, err := s.LatestRun(ctx, "packages", ""); full != nil || err != nil {
		t.Errorf("a scoped run is not a full run: %v %v", full, err)
	}
	got, err := s.LatestRun(ctx, "packages", "all")
	if err != nil || got == nil {
		t.Fatalf("LatestRun: %v %v", got, err)
	}
	if !got.FinishedAt.Equal(at) || got.Duration() != 2*time.Second || got.Scope != "all" {
		t.Errorf("times/scope wrong: %+v", got)
	}
	if len(got.Findings) != 2 || got.Findings[0].Details[1] != "b" || got.Findings[1].Details != nil {
		t.Errorf("findings wrong: %+v", got.Findings)
	}
	if string(got.Data) != `{"x":1}` || got.Stats[0].Value != "3" || got.Analysis != nil {
		t.Errorf("payload wrong: %+v", got)
	}
	if none, err := s.LatestRun(ctx, "packages", "other-scope"); none != nil || err != nil {
		t.Errorf("scope filter: %v %v", none, err)
	}
	if none, err := s.LatestRun(ctx, "repos", ""); none != nil || err != nil {
		t.Errorf("missing command should be nil, nil: %v %v", none, err)
	}
	a := &run.Analysis{Text: "looks fine", Model: "m", CreatedAt: at}
	if err := s.UpdateAnalysis(ctx, r.ID, a); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetRun(ctx, r.ID)
	if got.Analysis == nil || got.Analysis.Text != "looks fine" {
		t.Errorf("analysis not stored: %+v", got.Analysis)
	}
	if missing, err := s.GetRun(ctx, 999); missing != nil || err != nil {
		t.Errorf("GetRun missing: %v %v", missing, err)
	}
}

func TestHistoryLatestAndPrune(t *testing.T) {
	s := open(t)
	base := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		fs := make([]finding.Finding, i)
		for j := range fs {
			fs[j] = finding.Finding{Command: "system", Check: "c", Severity: finding.Warning, Subject: "s"}
		}
		if err := s.SaveRun(ctx, sampleRun("system", base.Add(time.Duration(i)*time.Hour), fs...)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SaveRun(ctx, sampleRun("packages", base, finding.Finding{Command: "packages", Severity: finding.Error})); err != nil {
		t.Fatal(err)
	}
	h, err := s.History(ctx, "system", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 2 || h[0].Counts[finding.Warning] != 3 || h[1].Counts[finding.Warning] != 2 {
		t.Errorf("history wrong: %+v", h)
	}
	latest, err := s.LatestPerCommand(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(latest) != 2 || latest["packages"].Counts[finding.Error] != 1 || latest["system"].Counts.Total() != 3 {
		t.Errorf("latest wrong: %+v", latest)
	}
	full := sampleRun("repos", base)
	if err := s.SaveRun(ctx, full); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 4; i++ {
		r := sampleRun("repos", base.Add(time.Duration(i)*time.Hour))
		r.Scope = "narrow"
		if err := s.SaveRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Prune(ctx, "repos", 2); err != nil {
		t.Fatal(err)
	}
	if r, err := s.LatestRun(ctx, "repos", ""); err != nil || r == nil || r.ID != full.ID {
		t.Errorf("narrow runs never push out the full one: %+v %v", r, err)
	}
	if r, _ := s.History(ctx, "repos", 0); len(r) != 3 {
		t.Errorf("the newest 2 of each scope: %d", len(r))
	}
	if err := s.Prune(ctx, "system", 2); err != nil {
		t.Fatal(err)
	}
	if h, _ = s.History(ctx, "system", 0); len(h) != 2 {
		t.Errorf("prune kept %d runs", len(h))
	}
	if h, _ = s.History(ctx, "packages", 0); len(h) != 1 {
		t.Error("prune touched another command")
	}
}

func TestTodosCRUD(t *testing.T) {
	s := open(t)
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	ts := []todo.Todo{
		{Key: "packages:a:1", Command: "packages", Title: "a", Priority: todo.High, Status: todo.Open, Source: todo.FromFinding,
			Details: []string{"d"}, CreatedAt: now, UpdatedAt: now, LastSeenAt: now},
		{Key: NextManualKey("", now), Command: "manual", Title: "write docs", Priority: todo.Low, Status: todo.Open,
			Source: todo.Manual, CreatedAt: now, UpdatedAt: now, LastSeenAt: now},
	}
	if err := s.SaveTodos(ctx, ts); err != nil {
		t.Fatal(err)
	}
	if ts[0].ID == 0 || ts[1].ID == 0 {
		t.Fatal("ids not written back")
	}
	later := now.Add(time.Hour)
	note := "fixing"
	got, err := s.SetTodoStatus(ctx, ts[0].ID, todo.InProgress, &note, later)
	if err != nil || got.Status != todo.InProgress || got.Note != "fixing" {
		t.Fatalf("SetTodoStatus: %+v %v", got, err)
	}
	if got, _ = s.SetTodoStatus(ctx, ts[0].ID, todo.Done, nil, later); !got.ResolvedAt.Equal(later) || got.Note != "fixing" {
		t.Errorf("done should set resolved_at and keep note: %+v", got)
	}
	if got, _ = s.SetTodoNote(ctx, ts[0].ID, "n2", later); got.Note != "n2" {
		t.Errorf("note: %+v", got)
	}
	all, err := s.Todos(ctx, "packages")
	if err != nil || len(all) != 1 || all[0].Details[0] != "d" || !all[0].CreatedAt.Equal(now) {
		t.Errorf("Todos: %+v %v", all, err)
	}
	if err := s.DeleteTodo(ctx, ts[0].ID); err == nil {
		t.Error("deleting a scanner task must fail")
	}
	if err := s.DeleteTodo(ctx, ts[1].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetTodo(ctx, ts[1].ID); err == nil {
		t.Error("manual task not deleted")
	}
	dup := []todo.Todo{{Key: "packages:a:1", Command: "packages", Title: "dup", Priority: todo.Low, Status: todo.Open, Source: todo.FromFinding}}
	if err := s.SaveTodos(ctx, dup); err == nil {
		t.Error("duplicate key must be rejected")
	}
}

func TestCache(t *testing.T) {
	s := open(t)
	if c, err := s.CacheGet(ctx, "h"); c != nil || err != nil {
		t.Fatalf("empty cache: %v %v", c, err)
	}
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	if err := s.CachePut(ctx, "h", CachedResponse{Model: "m", Text: "t1", CostUSD: 0.5, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.CachePut(ctx, "h", CachedResponse{Model: "m", Text: "t2", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	c, err := s.CacheGet(ctx, "h")
	if err != nil || c.Text != "t2" || !c.CreatedAt.Equal(now) {
		t.Errorf("cache: %+v %v", c, err)
	}
}

func TestReopenKeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRun(ctx, sampleRun("files", time.Now())); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if r, _ := s.LatestRun(ctx, "files", ""); r == nil {
		t.Error("run lost after reopen")
	}
}

func TestChanges(t *testing.T) {
	s := open(t)
	before, err := s.Changes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Todos(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.Changes(ctx); n != before {
		t.Errorf("a read changed the count: %d -> %d", before, n)
	}
	if err := s.SetSetting(ctx, "k", "v"); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.Changes(ctx); n <= before {
		t.Errorf("a write did not change the count: %d -> %d", before, n)
	}
}

// TestMigrateV1 opens a version 1 database whose update_items has no kind
// column and checks it is upgraded in place, keeping its rows.
func TestMigrateV1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`INSERT INTO meta VALUES ('schema_version', '1')`,
		`CREATE TABLE updates (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL DEFAULT '',
			started_at TEXT NOT NULL, finished_at TEXT NOT NULL)`,
		`CREATE TABLE update_items (update_id INTEGER NOT NULL REFERENCES updates(id) ON DELETE CASCADE,
			seq INTEGER NOT NULL, manager TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL,
			from_version TEXT NOT NULL DEFAULT '', to_version TEXT NOT NULL DEFAULT '', latest TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL, command TEXT NOT NULL DEFAULT '', code INTEGER NOT NULL DEFAULT 0,
			duration_ms INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL DEFAULT '', output TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (update_id, seq))`,
		`INSERT INTO updates(host, started_at, finished_at) VALUES ('h', '2026-10-01T12:00:00Z', '2026-10-01T12:00:00Z')`,
		`INSERT INTO update_items(update_id, seq, manager, id, name, status) VALUES (1, 0, 'uv', 'ruff', 'ruff', 'updated')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	_ = db.Close()

	for range 2 {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if v, _ := s.Setting(ctx, "schema_version"); v != strconv.Itoa(schemaVersion) {
			t.Errorf("schema_version = %q", v)
		}
		u, err := s.LastUpdate(ctx)
		if err != nil || u == nil || u.Items[0].Kind != "package" {
			t.Errorf("old rows read as packages: %+v %v", u, err)
		}
		_ = s.Close()
	}

	db, _ = sql.Open("sqlite", "file:"+path)
	newer := strconv.Itoa(schemaVersion + 1)
	_, _ = db.Exec(`UPDATE meta SET value=? WHERE key='schema_version'`, newer)
	_ = db.Close()
	if _, err := Open(path); err == nil || err.Error() != fmt.Sprintf("database schema version %s is not supported (want %d)", newer, schemaVersion) {
		t.Errorf("a newer database is refused: %v", err)
	}
}

func TestTrackedBins(t *testing.T) {
	s := open(t)
	at := time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)
	if err := s.SaveTrackedBin(ctx, packages.TrackedBin{Name: "bat", Repo: "sharkdp/bat"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveTrackedBin(ctx, packages.TrackedBin{Name: "bat", Repo: "sharkdp/bat", Asset: "*musl*", Version: "v0.26.1",
		SHA256: "abc", InstalledAt: at}); err != nil {
		t.Fatal(err)
	}
	got, err := s.TrackedBins(ctx)
	if err != nil || len(got) != 1 || got["bat"].Asset != "*musl*" || got["bat"].Version != "v0.26.1" || !got["bat"].InstalledAt.Equal(at) {
		t.Errorf("tracked: %+v %v", got, err)
	}
	if ok, err := s.DeleteTrackedBin(ctx, "bat"); !ok || err != nil {
		t.Errorf("delete: %v %v", ok, err)
	}
	if ok, _ := s.DeleteTrackedBin(ctx, "bat"); ok {
		t.Error("deleting twice")
	}
}

func TestRepoMetaAndTags(t *testing.T) {
	s := open(t)
	at := time.Date(2026, 10, 19, 0, 0, 0, 0, time.UTC)
	if err := s.SaveRepoMeta(ctx, []repos.Meta{{Key: "github.com/o/r", Topics: []string{"cli"}, Moved: "o/r2", CheckedAt: at}}); err != nil {
		t.Fatal(err)
	}
	m, err := s.RepoMeta(ctx)
	if err != nil || m["github.com/o/r"].Moved != "o/r2" || m["github.com/o/r"].Topics[0] != "cli" || !m["github.com/o/r"].CheckedAt.Equal(at) {
		t.Errorf("meta: %+v %v", m, err)
	}
	if err := s.SetRepoTags(ctx, "github.com/o/r", []string{"work", "go"}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRepoTags(ctx, "github.com/o/r", []string{"go"}, true); err != nil {
		t.Fatal(err)
	}
	tags, err := s.RepoTags(ctx)
	if err != nil || len(tags["github.com/o/r"]) != 1 || tags["github.com/o/r"][0] != "work" {
		t.Errorf("tags: %v %v", tags, err)
	}
}

func TestPruneCache(t *testing.T) {
	s := open(t)
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	for hash, age := range map[string]time.Duration{"old": 100 * 24 * time.Hour, "edge": 90*24*time.Hour + time.Minute, "new": time.Hour} {
		if err := s.CachePut(ctx, hash, CachedResponse{Model: "m", Text: hash, CreatedAt: now.Add(-age)}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.PruneCache(ctx, now.Add(-90*24*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("pruned %d %v, want 2", n, err)
	}
	for hash, kept := range map[string]bool{"old": false, "edge": false, "new": true} {
		if c, err := s.CacheGet(ctx, hash); err != nil || (c != nil) != kept {
			t.Errorf("%s: %+v %v, kept should be %v", hash, c, err, kept)
		}
	}
}

func TestMigrationLadder(t *testing.T) {
	if schemaVersion != len(migrations)+1 {
		t.Fatalf("schemaVersion %d needs %d migrations, have %d", schemaVersion, schemaVersion-1, len(migrations))
	}
	s := open(t)
	version := func() string {
		var v string
		if err := s.db.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if _, err := s.db.Exec(`UPDATE meta SET value='1' WHERE key='schema_version'`); err != nil {
		t.Fatal(err)
	}
	var ran []int
	step := func(n int) func(*sql.Tx) error {
		return func(tx *sql.Tx) error {
			ran = append(ran, n)
			_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS ladder (n INTEGER)`)
			return err
		}
	}
	boom := func(tx *sql.Tx) error {
		if _, err := tx.Exec(`CREATE TABLE half_done (n INTEGER)`); err != nil {
			return err
		}
		return errors.New("boom")
	}
	if err := migrate(s.db, 1, []func(*sql.Tx) error{step(2), boom}); err == nil || !strings.Contains(err.Error(), "version 3: boom") {
		t.Fatalf("failing step: %v", err)
	}
	if version() != "2" {
		t.Errorf("the step before the failure stays applied: version %s", version())
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name='half_done'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("a failed step is rolled back: %d %v", n, err)
	}
	ran = nil
	if err := migrate(s.db, 2, []func(*sql.Tx) error{step(2), step(3)}); err != nil || version() != "3" || len(ran) != 1 || ran[0] != 3 {
		t.Errorf("resuming at version 2 runs only the later step: %v ran %v version %s", err, ran, version())
	}
}

func TestPreviousRun(t *testing.T) {
	s := open(t)
	base := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	first := sampleRun("packages", base, finding.Finding{Command: "packages", Check: "a", Severity: finding.Notice})
	scoped := sampleRun("packages", base.Add(time.Hour))
	scoped.Scope = "uv"
	other := sampleRun("system", base.Add(2*time.Hour))
	second := sampleRun("packages", base.Add(3*time.Hour))
	for _, r := range []*run.Run{first, scoped, other, second} {
		if err := s.SaveRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	prev, err := s.PreviousRun(ctx, second)
	if err != nil || prev == nil || prev.ID != first.ID || len(prev.Findings) != 1 {
		t.Fatalf("the previous full packages run, with findings: %+v %v", prev, err)
	}
	if prev, err := s.PreviousRun(ctx, first); err != nil || prev != nil {
		t.Errorf("the first run has none: %+v %v", prev, err)
	}
	if prev, err := s.PreviousRun(ctx, scoped); err != nil || prev != nil {
		t.Errorf("a scoped run compares with its own scope only: %+v %v", prev, err)
	}
}

func TestMigrateV2AddsInstalledAt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`INSERT INTO meta VALUES ('schema_version', '2')`,
		`CREATE TABLE package_meta (manager TEXT NOT NULL, id TEXT NOT NULL, registry TEXT NOT NULL DEFAULT '',
			latest TEXT NOT NULL DEFAULT '', latest_at TEXT NOT NULL DEFAULT '', installed TEXT NOT NULL DEFAULT '',
			installed_yanked INTEGER NOT NULL DEFAULT 0, deprecated TEXT NOT NULL DEFAULT '', archived INTEGER NOT NULL DEFAULT 0,
			description TEXT NOT NULL DEFAULT '', repo TEXT NOT NULL DEFAULT '', homepage TEXT NOT NULL DEFAULT '',
			license TEXT NOT NULL DEFAULT '', keywords TEXT NOT NULL DEFAULT '[]', checked_at TEXT NOT NULL DEFAULT '',
			described_at TEXT NOT NULL DEFAULT '', tagged_at TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (manager, id))`,
		`INSERT INTO package_meta(manager, id, latest, installed) VALUES ('uv', 'ruff', '0.9.0', '0.8.0')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	_ = db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ms, err := s.PackageMeta(ctx)
	if err != nil || ms["uv:ruff"].Latest != "0.9.0" || !ms["uv:ruff"].InstalledAt.IsZero() {
		t.Fatalf("old rows read with no installed date: %+v %v", ms, err)
	}
	at := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	m := ms["uv:ruff"]
	m.InstalledAt = at
	if err := s.SavePackageMeta(ctx, []packages.Meta{m}); err != nil {
		t.Fatal(err)
	}
	if ms, _ = s.PackageMeta(ctx); !ms["uv:ruff"].InstalledAt.Equal(at) {
		t.Errorf("installed_at round trip: %v", ms["uv:ruff"].InstalledAt)
	}
}

func TestPruneClosedTodos(t *testing.T) {
	s := open(t)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	old, recent := now.Add(-100*24*time.Hour), now.Add(-10*24*time.Hour)
	mk := func(key string, st todo.Status, updated, resolved time.Time) todo.Todo {
		return todo.Todo{Key: key, Command: "repos", Title: key, Priority: todo.Low, Status: st, Source: todo.FromFinding,
			CreatedAt: old.Add(-time.Hour), UpdatedAt: updated, LastSeenAt: updated, ResolvedAt: resolved}
	}
	if err := s.SaveTodos(ctx, []todo.Todo{
		mk("done-old", todo.Done, old, time.Time{}),       // closed by hand, long ago: deleted
		mk("resolved-old", todo.Resolved, recent, old),    // resolved long ago, touched since: deleted
		mk("resolved-new", todo.Resolved, recent, recent), // kept
		mk("wontdo-old", todo.WontDo, old, time.Time{}),   // always kept
		mk("open-old", todo.Open, old, time.Time{}),       // open: kept
		mk("done-new", todo.Done, recent, time.Time{}),    // kept
	}); err != nil {
		t.Fatal(err)
	}
	n, err := s.PruneClosedTodos(ctx, now.Add(-90*24*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("pruned %d: %v", n, err)
	}
	ts, err := s.Todos(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, x := range ts {
		keys = append(keys, x.Key)
	}
	slices.Sort(keys)
	if want := []string{"done-new", "open-old", "resolved-new", "wontdo-old"}; !slices.Equal(keys, want) {
		t.Errorf("kept %v, want %v", keys, want)
	}
}

func TestRunDelta(t *testing.T) {
	s := open(t)
	base := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	f := func(subject string, sev finding.Severity) finding.Finding {
		return finding.Finding{Command: "repos", Check: "repo.dirty", Subject: subject, Severity: sev}
	}
	first := sampleRun("repos", base, f("a", finding.Notice), f("b", finding.Notice))
	scoped := sampleRun("repos", base.Add(time.Hour), f("z", finding.Notice))
	scoped.Scope = "x"
	second := sampleRun("repos", base.Add(2*time.Hour), f("b", finding.Warning), f("c", finding.Notice), f("d", finding.Notice), f("d", finding.Notice))
	for _, r := range []*run.Run{first, scoped, second} {
		if err := s.SaveRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	added, resolved, ok, err := s.RunDelta(ctx, second.ID)
	if err != nil || !ok || added != 2 || resolved != 1 {
		t.Errorf("c and d added (d once), a resolved, b kept despite its severity: +%d -%d %v %v", added, resolved, ok, err)
	}
	if _, _, ok, err := s.RunDelta(ctx, first.ID); ok || err != nil {
		t.Errorf("no earlier run: %v %v", ok, err)
	}
	if _, _, ok, _ := s.RunDelta(ctx, scoped.ID); ok {
		t.Error("a scoped run compares with its own scope only")
	}
}

func TestActivityLog(t *testing.T) {
	s := open(t)
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	tk := todo.Todo{Key: "repos:repo.dirty:/r/a", Command: "repos", Check: "repo.dirty", Title: "commit /r/a", Priority: todo.Low,
		Status: todo.Open, Source: todo.FromFinding, Details: []string{"2 files"}, CreatedAt: t0, UpdatedAt: t0, LastSeenAt: t0}
	if err := s.SaveTodos(ctx, []todo.Todo{tk}); err != nil {
		t.Fatal(err)
	}
	tk = mustTodo(t, s, "repos:repo.dirty:/r/a")
	// A rescan resolves it, a later one reopens it, then the user marks it done.
	tk.Status, tk.ResolvedAt, tk.UpdatedAt = todo.Resolved, t0.Add(time.Hour), t0.Add(time.Hour)
	if err := s.SaveTodos(ctx, []todo.Todo{tk}); err != nil {
		t.Fatal(err)
	}
	tk.Status, tk.ResolvedAt, tk.UpdatedAt = todo.Open, time.Time{}, t0.Add(2*time.Hour)
	if err := s.SaveTodos(ctx, []todo.Todo{tk}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetTodoStatus(ctx, tk.ID, todo.Done, nil, t0.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// An unchanged save records nothing.
	if _, err := s.SetTodoNote(ctx, tk.ID, "ok", t0.Add(4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveUpdate(ctx, &packages.Update{StartedAt: t0, FinishedAt: t0.Add(5 * time.Hour), Items: []packages.UpdateResult{
		{Manager: "uv", Name: "ruff", ID: "ruff", From: "0.8.0", To: "0.9.0", Status: packages.UpdateOK},
		{Manager: "uv", Name: "black", ID: "black", Status: packages.UpdateFailed},
		{Manager: "repo", Name: "/r/a", ID: "/r/a", Status: packages.UpdateOK, Kind: "sync"},
	}}); err != nil {
		t.Fatal(err)
	}
	as, err := s.Activities(ctx, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range as {
		got = append(got, a.Kind+" "+a.Command+" "+a.Action+" "+a.Subject)
	}
	want := []string{"sync repos updated repo:/r/a", "package packages updated uv:ruff", "task repos done repos:repo.dirty:/r/a",
		"task repos reopened repos:repo.dirty:/r/a", "task repos resolved repos:repo.dirty:/r/a"}
	if !slices.Equal(got, want) {
		t.Fatalf("activity\n got %q\nwant %q", got, want)
	}
	if as[4].Title != "commit /r/a" || as[4].Details[0] != "2 files" || !as[4].At.Equal(t0.Add(time.Hour)) || as[1].From != "0.8.0" {
		t.Errorf("rows keep the task and the versions: %+v %+v", as[4], as[1])
	}
	if since, _ := s.Activities(ctx, t0.Add(150*time.Minute), 1); len(since) != 1 || since[0].Kind != "sync" {
		t.Errorf("since and limit: %+v", since)
	}
	prev, err := s.PreviousFix(ctx, "repos:repo.dirty:/r/a")
	if err != nil || prev == nil || prev.Action != "done" {
		t.Errorf("previous fix: %+v %v", prev, err)
	}
	// Pruning the closed task leaves its history.
	if n, _ := s.PruneClosedTodos(ctx, t0.Add(100*time.Hour)); n != 1 {
		t.Fatalf("pruned %d", n)
	}
	if as, _ := s.Activities(ctx, time.Time{}, 0); len(as) != 5 {
		t.Errorf("activity outlives the task: %d", len(as))
	}
}

func mustTodo(t *testing.T, s *Store, key string) todo.Todo {
	t.Helper()
	ts, err := s.Todos(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range ts {
		if x.Key == key {
			return x
		}
	}
	t.Fatalf("no task %s", key)
	return todo.Todo{}
}

// Every call counts against the daily caps, however often its answer was
// replaced in the cache.
func TestAICalls(t *testing.T) {
	s := open(t)
	day := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	for _, c := range []AICall{
		{At: day.Add(-time.Hour), Provider: "claude", CostUSD: 5},
		{At: day.Add(time.Hour), Provider: "claude", CostUSD: 0.5},
		{At: day.Add(time.Hour), Provider: "claude", CostUSD: 0.5},
		{At: day.Add(2 * time.Hour), Provider: "codex"},
	} {
		if err := s.RecordAICall(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if sum, err := s.AICostSince(ctx, day); err != nil || sum != 1 {
		t.Errorf("spent today: %v %v", sum, err)
	}
	if n, err := s.AIUnpricedSince(ctx, day); err != nil || n != 1 {
		t.Errorf("calls without a price: %v %v", n, err)
	}
	if err := s.RecordAICall(ctx, AICall{At: day.Add(365 * 24 * time.Hour), Provider: "claude"}); err != nil {
		t.Fatal(err)
	}
	if sum, _ := s.AICostSince(ctx, time.Time{}); sum != 0 {
		t.Errorf("old calls go: %v", sum)
	}
}

func TestMigrateV3SeedsAICalls(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := s.CachePut(ctx, "h", CachedResponse{Model: "codex gpt", Text: "t", CostUSD: 0.25, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`UPDATE meta SET value='3' WHERE key='schema_version'`, `ALTER TABLE package_meta DROP COLUMN pushed_at`, `DROP TABLE ai_calls`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Close()
	for range 2 {
		if s, err = Open(path); err != nil {
			t.Fatal(err)
		}
		if sum, err := s.AICostSince(ctx, now.Add(-time.Minute)); err != nil || sum != 0.25 {
			t.Errorf("seeded once from the cache: %v %v", sum, err)
		}
		m := packages.Meta{Manager: "uv", ID: "x", PushedAt: now.UTC().Truncate(time.Second)}
		if err := s.SavePackageMeta(ctx, []packages.Meta{m}); err != nil {
			t.Fatal(err)
		}
		if got, _ := s.PackageMeta(ctx); !got["uv:x"].PushedAt.Equal(m.PushedAt) {
			t.Errorf("pushed_at: %+v", got)
		}
		_ = s.Close()
	}
}
