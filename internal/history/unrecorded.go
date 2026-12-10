package history

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var startTime = regexp.MustCompile(`^: ([0-9]+):`)

const (
	recentSpan = 7 * 24 * time.Hour
	// recentGrace leaves out commands a running shell may not have saved.
	recentGrace = time.Hour
)

// Unrecorded counts the distinct commands zsh history files gained in the
// last week, and how many of those histdb does not hold.
func Unrecorded(ctx context.Context, o Options, now time.Time) (recent, missing int, err error) {
	cmds := map[string]bool{}
	for _, path := range o.Files {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > o.MaxBytes {
			continue
		}
		body, err := os.ReadFile(path) // #nosec G304 -- configured history files
		if err != nil || o.format(path, body) != "zsh" {
			continue
		}
		lines := strings.Split(string(body), "\n")
		for _, e := range parse(string(body), "zsh") {
			m := startTime.FindStringSubmatch(lines[e.line-1])
			if m == nil {
				continue
			}
			sec, _ := strconv.ParseInt(m[1], 10, 64)
			if age := now.Sub(time.Unix(sec, 0)); age >= recentGrace && age <= recentSpan {
				cmds[blanks(e.text)] = true
			}
		}
	}
	if len(cmds) == 0 {
		return 0, 0, nil
	}
	recent = len(cmds)
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(o.HistDB)+"?mode=ro")
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = db.Close() }()
	rows, err := db.QueryContext(ctx, `SELECT argv FROM commands`)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var argv string
		if err := rows.Scan(&argv); err != nil {
			return 0, 0, err
		}
		delete(cmds, blanks(argv))
	}
	return recent, len(cmds), rows.Err()
}

// blanks folds runs of whitespace, which zsh may have reduced in one of
// the two places.
func blanks(s string) string { return strings.Join(strings.Fields(s), " ") }
