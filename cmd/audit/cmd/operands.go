package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/njhoffman/audit/internal/config"
	"github.com/njhoffman/audit/internal/core"
	"github.com/njhoffman/audit/internal/exec"
	"github.com/njhoffman/audit/internal/files"
	"github.com/njhoffman/audit/internal/history"
	"github.com/njhoffman/audit/internal/log"
	"github.com/njhoffman/audit/internal/packages"
	"github.com/njhoffman/audit/internal/plain"
	"github.com/njhoffman/audit/internal/render"
	"github.com/njhoffman/audit/internal/repos"
	"github.com/njhoffman/audit/internal/run"
	"github.com/njhoffman/audit/internal/scripts"
	"github.com/njhoffman/audit/internal/store"
	"github.com/njhoffman/audit/internal/todo"
)

// operand is one saved thing an argument can name, with its summary.
type operand struct{ Value, Summary string }

// operandQuery is what is typed around the word being completed.
type operandQuery struct {
	// path is the command's path, args the operands before the word.
	path string
	args []string
	// word is what is typed of it; del is set by --delete.
	word string
	del  bool
}

// operandSet is a kind of operand completed from audit's own database. Its
// name is the completion group (zsh tag), which previews can tell apart.
type operandSet struct {
	Name string
	list func(ctx context.Context, a *app, q operandQuery) ([]operand, error)
}

var (
	taskOperands    = &operandSet{"tasks", listTaskOperands}
	packageOperands = &operandSet{"packages", listPackageOperands}
	repoOperands    = &operandSet{"repos", listRepoOperands}
	scriptOperands  = &operandSet{"scripts", listScriptOperands}
	runOperands     = &operandSet{"runs", listRunOperands}
	backupOperands  = &operandSet{"backups", listBackupOperands}
	binOperands     = &operandSet{"bins", listBinOperands}
	pkgTagOperands  = &operandSet{"package-tags", listPackageTagOperands}
	repoTagOperands = &operandSet{"repo-tags", listRepoTagOperands}
)

// argOperands maps "PATH PLACEHOLDER", and flagOperands "PATH --flag", to
// what completes it.
var argOperands = map[string]*operandSet{
	"audit todo show ID":                   taskOperands,
	"audit todo set ID":                    taskOperands,
	"audit todo note ID":                   taskOperands,
	"audit todo rm ID":                     taskOperands,
	"audit todo explain ID":                taskOperands,
	"audit todo fix ID":                    taskOperands,
	"audit packages info PACKAGE":          packageOperands,
	"audit packages tag PACKAGE":           packageOperands,
	"audit packages tag TAG":               pkgTagOperands,
	"audit packages update PACKAGE":        packageOperands,
	"audit packages registry PACKAGE":      packageOperands,
	"audit packages bins track NAME":       binOperands,
	"audit packages bins untrack NAME":     binOperands,
	"audit packages bins install NAME":     binOperands,
	"audit repos info REPO":                repoOperands,
	"audit repos tag REPO":                 repoOperands,
	"audit repos tag TAG":                  repoTagOperands,
	"audit repos sync REPO":                repoOperands,
	"audit scripts info SCRIPT":            scriptOperands,
	"audit scripts describe SCRIPT":        scriptOperands,
	"audit history runs diff A":            runOperands,
	"audit history runs diff B":            runOperands,
	"audit history backups restore BACKUP": backupOperands,
}

var flagOperands = map[string]*operandSet{
	"audit packages --tag":      pkgTagOperands,
	"audit packages list --tag": pkgTagOperands,
	"audit repos --tag":         repoTagOperands,
}

// operandTimeout bounds a Tab press on a busy database.
const operandTimeout = 2 * time.Second

// complete lists the operands for q from the saved results. It reads only:
// no config or database is created, migrated or pruned, and nothing is
// scanned. Any failure offers nothing, since a message would land in the
// middle of the command line.
func (s *operandSet) complete(configPath string, q operandQuery) []cobra.Completion {
	ctx, cancel := context.WithTimeout(context.Background(), operandTimeout)
	defer cancel()
	cfg, _, err := config.Load(configPath)
	if err != nil {
		return nil
	}
	st, err := store.OpenReadOnly(cfg.DBPath())
	if err != nil {
		return nil
	}
	defer func() { _ = st.Close() }()
	a := newApp(io.Discard, io.Discard)
	a.cfg, a.store, a.env = cfg, st, exec.FromOS()
	a.log = log.New(log.Options{Out: io.Discard})
	ops, err := s.list(ctx, a, q)
	if err != nil {
		return nil
	}
	var out []cobra.Completion
	for _, o := range ops {
		if o.Value == "" || strings.ContainsAny(o.Value, "\t\n\r") || slices.Contains(q.args, o.Value) {
			continue
		}
		out = append(out, cobra.CompletionWithDesc(o.Value, strings.ReplaceAll(plain.Line(o.Summary), "\t", " ")))
	}
	return out
}

// savedData reads the latest full run of command into v; false when there
// is none.
func (a *app) savedData(ctx context.Context, command string, v any) (*run.Run, bool, error) {
	r, err := a.store.LatestRun(ctx, command, "")
	if err != nil || r == nil || len(r.Data) == 0 {
		return nil, false, err
	}
	return r, true, json.Unmarshal(r.Data, v)
}

// listTaskOperands lists the open and in-progress tasks, most urgent first.
// show and set also take closed ones (set reopens them), and rm only the
// tasks added by hand.
func listTaskOperands(ctx context.Context, a *app, q operandQuery) ([]operand, error) {
	ts, err := a.store.Todos(ctx, "")
	if err != nil {
		return nil, err
	}
	closed := q.path == "audit todo show" || q.path == "audit todo set"
	isOpen := func(t todo.Todo) bool { return t.Status == todo.Open || t.Status == todo.InProgress }
	ts = slices.DeleteFunc(ts, func(t todo.Todo) bool {
		if q.path == "audit todo rm" {
			return t.Source != todo.Manual
		}
		return !closed && !isOpen(t)
	})
	slices.SortStableFunc(ts, func(x, y todo.Todo) int {
		if isOpen(x) != isOpen(y) {
			if isOpen(x) {
				return -1
			}
			return 1
		}
		return slices.Index(todo.Priorities, x.Priority) - slices.Index(todo.Priorities, y.Priority)
	})
	out := make([]operand, len(ts))
	for i, t := range ts {
		state := string(t.Priority)
		if t.Status != todo.Open {
			state += ", " + strings.ReplaceAll(string(t.Status), "_", "-")
		}
		out[i] = operand{strconv.FormatInt(t.ID, 10), fmt.Sprintf("%s (%s): %s", t.Command, state, t.Title)}
	}
	return out, nil
}

// listPackageOperands lists the installed packages by name, as manager:name
// where the name is ambiguous or a manager is typed. update gets only the
// packages behind, registry only those a registry knows.
func listPackageOperands(ctx context.Context, a *app, q operandQuery) ([]operand, error) {
	var d packages.Data
	r, ok, err := a.savedData(ctx, packages.Command, &d)
	if err != nil || !ok {
		return nil, err
	}
	as, err := a.annotated(ctx, r, packages.Query{})
	if err != nil {
		return nil, err
	}
	keys := map[string]map[string]bool{}
	for _, an := range as {
		for _, it := range an.Items {
			if keys[it.Name] == nil {
				keys[it.Name] = map[string]bool{}
			}
			keys[it.Name][it.Key()] = true
		}
	}
	var out []operand
	seen := map[string]bool{}
	for _, an := range as {
		for _, it := range an.Items {
			if (q.path == "audit packages update" && !it.Gap.Behind()) ||
				(q.path == "audit packages registry" && it.Registry() == "") {
				continue
			}
			name := it.Name
			if len(keys[name]) > 1 || strings.Contains(q.word, ":") {
				name = it.Manager + ":" + name
			}
			if seen[name] || slices.Contains(q.args, it.Manager+":"+it.Name) {
				continue
			}
			seen[name] = true
			version := it.Version
			if it.Gap.Behind() {
				latest, _ := packages.LatestCells(it, timeNow())
				version += " -> " + latest
			}
			sum := strings.TrimSpace(it.Manager + " " + version)
			if it.Meta != nil && it.Meta.Description != "" {
				sum += ": " + it.Meta.Description
			}
			out = append(out, operand{name, sum})
		}
	}
	return out, nil
}

// listBinOperands lists the tracked binaries, or for track the loose ones
// that are not tracked yet.
func listBinOperands(ctx context.Context, a *app, q operandQuery) ([]operand, error) {
	tracked, err := a.store.TrackedBins(ctx)
	if err != nil {
		return nil, err
	}
	var out []operand
	if q.path != "audit packages bins track" {
		for _, b := range tracked {
			out = append(out, operand{b.Name, strings.TrimSpace(b.Repo + " " + b.Version)})
		}
		slices.SortFunc(out, func(x, y operand) int { return strings.Compare(x.Value, y.Value) })
		return out, nil
	}
	var d packages.Data
	if _, ok, err := a.savedData(ctx, packages.Command, &d); err != nil || !ok {
		return nil, err
	}
	for _, inv := range d.Inventories {
		if inv.Manager != packages.BinsManager {
			continue
		}
		for _, p := range inv.Packages {
			if _, ok := tracked[p.Name]; !ok {
				out = append(out, operand{p.Name, "not tracked"})
			}
		}
	}
	return out, nil
}

// savedRepos are the repos of the last scan, joined with their tags.
func (a *app) savedRepos(ctx context.Context) ([]repos.Item, error) {
	var d repos.Data
	r, ok, err := a.savedData(ctx, repos.Command, &d)
	if err != nil || !ok {
		return nil, err
	}
	return a.repoItems(ctx, r, repos.Query{})
}

// repoOperandName is the shortest name that finds it alone: its name,
// owner/name, else its path.
func repoOperandName(it repos.Item, all []repos.Item) string {
	for _, name := range []string{it.Name, it.Owner + "/" + it.Name} {
		n := 0
		for _, o := range all {
			if o.Host != "" && strings.HasSuffix(o.Key(), "/"+strings.ToLower(name)) {
				n++
			}
		}
		if it.Host != "" && it.Name != "" && n == 1 {
			return name
		}
	}
	return it.Path
}

func listRepoOperands(ctx context.Context, a *app, _ operandQuery) ([]operand, error) {
	items, err := a.savedRepos(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]operand, len(items))
	for i, it := range items {
		sum := it.Path
		if it.Host != "" {
			sum = it.Owner + "/" + it.Name
		}
		sum += " (" + render.RepoState(it.Repo) + ")"
		if it.Meta != nil && it.Meta.Description != "" {
			sum += ": " + it.Meta.Description
		}
		out[i] = operand{repoOperandName(it, items), sum}
	}
	return out, nil
}

// listScriptOperands lists the scripts by name, by path where two share one.
func listScriptOperands(ctx context.Context, a *app, _ operandQuery) ([]operand, error) {
	var d scripts.Data
	if _, ok, err := a.savedData(ctx, scripts.Command, &d); err != nil || !ok {
		return nil, err
	}
	names := map[string]int{}
	for _, s := range d.Scripts {
		names[s.Name]++
	}
	out := make([]operand, len(d.Scripts))
	for i, s := range d.Scripts {
		name := s.Name
		if names[name] > 1 {
			name = s.Path
		}
		sum := s.Description
		if sum == "" {
			sum = strings.TrimSpace(s.Lang + " script without a description")
		}
		out[i] = operand{name, sum}
	}
	return out, nil
}

// runOperandLimit is how many saved runs are offered.
const runOperandLimit = 200

// listRunOperands lists the saved runs, newest first; after a first run,
// only the others of its command.
func listRunOperands(ctx context.Context, a *app, q operandQuery) ([]operand, error) {
	command := ""
	if len(q.args) > 0 {
		id, err := strconv.ParseInt(q.args[0], 10, 64)
		if err != nil {
			return nil, err
		}
		r, err := a.store.GetRun(ctx, id)
		if err != nil || r == nil {
			return nil, err
		}
		command = r.Command
	}
	rs, err := a.store.History(ctx, command, runOperandLimit)
	if err != nil {
		return nil, err
	}
	out := make([]operand, len(rs))
	for i, r := range rs {
		n := 0
		for _, c := range r.Counts {
			n += c
		}
		sum := fmt.Sprintf("%s %s, %d finding(s)", r.Command, r.FinishedAt.Local().Format("2006-01-02 15:04"), n)
		if r.Scope != "" {
			sum += ", scope " + r.Scope
		}
		out[i] = operand{strconv.FormatInt(r.ID, 10), sum}
	}
	return out, nil
}

func listBackupOperands(_ context.Context, a *app, _ operandQuery) ([]operand, error) {
	bs, err := history.FindBackups(core.NewHistory(a.cfg, a.env).Options)
	if err != nil {
		return nil, err
	}
	out := make([]operand, len(bs))
	for i, b := range bs {
		out[i] = operand{b.Path, fmt.Sprintf("of %s, %s ago, %s", b.Of, run.HumanAge(timeNow().Sub(b.CreatedAt)), files.Human(b.Size))}
	}
	return out, nil
}

// countTags lists tags by name with how many things carry each.
func countTags(lists [][]string, what string) []operand {
	n := map[string]int{}
	for _, l := range lists {
		for _, t := range l {
			n[t]++
		}
	}
	out := make([]operand, 0, len(n))
	for t, c := range n {
		out = append(out, operand{t, fmt.Sprintf("%d %s", c, what)})
	}
	slices.SortFunc(out, func(x, y operand) int { return strings.Compare(x.Value, y.Value) })
	return out
}

// listPackageTagOperands lists the tags in use; with --delete, the ones
// stored on the package named (automatic tags cannot be removed).
func listPackageTagOperands(ctx context.Context, a *app, q operandQuery) ([]operand, error) {
	var d packages.Data
	r, ok, err := a.savedData(ctx, packages.Command, &d)
	if err != nil || !ok {
		return nil, err
	}
	if q.del && len(q.args) > 0 {
		found := parseRefs(q.args[:1])[0].Find(d.Inventories)
		tags, err := a.store.PackageTags(ctx)
		if err != nil || len(found) != 1 {
			return nil, err
		}
		return countTags([][]string{store.TagsByKey(tags)[found[0].Key()]}, "package(s): "+found[0].Name), nil
	}
	as, err := a.annotated(ctx, r, packages.Query{})
	if err != nil {
		return nil, err
	}
	var lists [][]string
	for _, an := range as {
		for _, it := range an.Items {
			lists = append(lists, it.Tags)
		}
	}
	return countTags(lists, "package(s)"), nil
}

// listRepoTagOperands is listPackageTagOperands for repos.
func listRepoTagOperands(ctx context.Context, a *app, q operandQuery) ([]operand, error) {
	items, err := a.savedRepos(ctx)
	if err != nil {
		return nil, err
	}
	if q.del && len(q.args) > 0 {
		stored, err := a.store.RepoTags(ctx)
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			if repoOperandName(it, items) == q.args[0] {
				return countTags([][]string{stored[it.Key()]}, "repo(s): "+it.Name), nil
			}
		}
		return nil, nil
	}
	lists := make([][]string, len(items))
	for i, it := range items {
		lists[i] = it.Tags
	}
	return countTags(lists, "repo(s)"), nil
}
