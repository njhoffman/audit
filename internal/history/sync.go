package history

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// SyncPlan is a zsh history file rebuilt from histdb, not yet written.
// Command text stays in memory and is never serialized.
type SyncPlan struct {
	Path string `json:"path"`
	// HistDB counts histdb's entries, File the file's current ones.
	HistDB int `json:"histdb"`
	File   int `json:"file"`
	// Host is the machine whose histdb entries are used, "" for every one.
	Host string `json:"host,omitempty"`
	// Missing counts the file's distinct commands histdb does not hold.
	Missing int `json:"missing"`
	// Refusal says why the plan must not be applied without force ("" when
	// it may): histdb is empty, lacks some of the file's commands, or holds
	// fewer entries than the file, so replacing it would drop some.
	Refusal     string `json:"refusal,omitempty"`
	original    []byte
	replacement []byte
	info        os.FileInfo
}

// PlanSync reads the zsh history at path and histdb at dbPath and builds the
// replacement: one extended-history record per histdb entry of host ("" for
// every machine's: a histdb can be merged across several), with its start
// time and duration, metafied as zsh writes its history.
func PlanSync(ctx context.Context, dbPath, path, host string) (SyncPlan, error) {
	p := SyncPlan{Path: path, Host: host}
	if dbPath == "" {
		return p, errors.New("shell_history.histdb is not set")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return p, err
	}
	if err := safeHistory(info); err != nil {
		return p, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0) // #nosec G304 -- configured history path
	if err != nil {
		return p, err
	}
	body, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil {
		return p, err
	}
	p.info, p.original = info, body
	entries := parse(string(body), "zsh")
	p.File = len(entries)
	missing := map[string]bool{}
	for _, e := range entries {
		missing[blanks(e.text)] = true
	}

	if _, err := os.Stat(dbPath); err != nil {
		return p, fmt.Errorf("histdb %s: %w", dbPath, err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?mode=ro")
	if err != nil {
		return p, err
	}
	defer func() { _ = db.Close() }()
	rows, err := db.QueryContext(ctx, `SELECT h.start_time, coalesce(h.duration,0), c.argv FROM history h JOIN commands c ON c.id=h.command_id
		LEFT JOIN places p ON p.id=h.place_id WHERE ?1='' OR p.host=?1 ORDER BY h.start_time, h.id`, host)
	if err != nil {
		return p, fmt.Errorf("read histdb: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out strings.Builder
	for rows.Next() {
		var started, duration int64
		var command string
		if err := rows.Scan(&started, &duration, &command); err != nil {
			return p, err
		}
		if !utf8.ValidString(command) {
			return p, errors.New("histdb contains invalid UTF-8 command data")
		}
		delete(missing, blanks(command))
		command = strings.ReplaceAll(metafy(command), "\n", "\\\n")
		fmt.Fprintf(&out, ": %d:%d;%s\n", started, duration, command)
		p.HistDB++
	}
	if err := rows.Err(); err != nil {
		return p, err
	}
	p.replacement = []byte(out.String())
	p.Missing = len(missing)
	switch {
	case p.HistDB == 0 && host != "":
		p.Refusal = fmt.Sprintf("histdb has no entries of %s; replacing the file would empty it (--all-hosts takes every machine's)", host)
	case p.HistDB == 0:
		p.Refusal = "histdb has no entries; replacing the file would empty it"
	case p.Missing > 0:
		p.Refusal = fmt.Sprintf("histdb lacks commands the file has; replacing it would drop the %d distinct ones missing (pass --force to accept that)", p.Missing)
	case p.HistDB < p.File:
		p.Refusal = fmt.Sprintf("histdb has %d entries and the file %d; replacing it would drop the %d histdb never recorded (pass --force to accept that)",
			p.HistDB, p.File, p.File-p.HistDB)
	}
	return p, nil
}

// ApplySync writes the plan under the same locks and checks as a prune and
// returns the backup's path. A plan with a Refusal is applied only with
// force, and never when histdb is empty.
func ApplySync(ctx context.Context, p SyncPlan, force bool) (string, error) {
	if p.info == nil {
		return "", errors.New("empty history sync plan")
	}
	if p.HistDB == 0 {
		return "", errors.New(p.Refusal)
	}
	if p.Refusal != "" && !force {
		return "", errors.New(p.Refusal)
	}
	return replaceHistory(ctx, p.Path, p.info, p.original, p.replacement)
}

// metafy escapes the bytes zsh reserves internally, as zsh itself does when
// it writes a history file (measured against zsh 5.9: 0x83 through 0xa2
// become 0x83 followed by the byte xor 0x20). Unescaped, zsh would misread a
// command holding them, such as "ă" (c4 83) or "→" (e2 86 92).
func metafy(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x83 && c <= 0xa2 {
			b.WriteByte(0x83)
			c ^= 0x20
		}
		b.WriteByte(c)
	}
	return b.String()
}

// FormatOf names the format Scan and PlanPrune read the history at path
// in: the configured one, else the one detected from the start of the file.
// configured says which.
func FormatOf(o Options, path string) (format string, configured bool, err error) {
	if f := o.Formats[path]; f != "" {
		return f, true, nil
	}
	f, err := detectFormat(path)
	return f, false, err
}

func detectFormat(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- configured history path
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, 4096)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return "", err
	}
	return formatOf(path, head[:n]), nil
}

// unmetafy undoes metafy: zsh's history holds commands escaped that way, and
// patterns and duplicates are compared against the text the user typed.
func unmetafy(s string) string {
	if !strings.Contains(s, "\x83") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x83 && i+1 < len(s) {
			i++
			b.WriteByte(s[i] ^ 0x20)
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
