package history

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUnrecorded(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	at := func(ago time.Duration, cmd string) string {
		return fmt.Sprintf(": %d:0;%s\n", now.Add(-ago).Unix(), cmd)
	}
	file := filepath.Join(dir, "zsh_history")
	body := at(30*24*time.Hour, "old") + at(48*time.Hour, "git  status") + at(24*time.Hour, "echo a\\\nb") +
		at(24*time.Hour, "lost") + at(23*time.Hour, "lost") + at(time.Minute, "just now")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "histdb.db")
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"CREATE TABLE commands (id INTEGER PRIMARY KEY, argv TEXT)",
		"INSERT INTO commands(argv) VALUES ('git status'), ('echo a\nb')"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	o := Options{Files: []string{file, filepath.Join(dir, "missing")}, HistDB: dbPath, MaxBytes: 1 << 20}
	recent, missing, err := Unrecorded(t.Context(), o, now)
	if err != nil || recent != 3 || missing != 1 {
		t.Errorf("recent %d, missing %d, %v", recent, missing, err)
	}
	o.HistDB = file
	if _, _, err := Unrecorded(t.Context(), o, now); err == nil {
		t.Error("an unreadable histdb is an error")
	}
}
