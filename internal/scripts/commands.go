package scripts

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/njhoffman/audit/internal/exec"
)

var (
	commandName = regexp.MustCompile(`^[a-z][a-z0-9_+-]+$`)
	// zshGuard is zsh's test for an installed command: $+commands[name].
	zshGuard = regexp.MustCompile(`\+commands\[([A-Za-z0-9_.+-]+)\]`)
)

// wrappers run the command that follows them.
var wrappers = map[string]bool{"sudo": true, "exec": true, "command": true, "nohup": true}

// guards test whether a command is there, so calling it is optional.
var guards = map[string]bool{"command": true, "type": true, "which": true, "hash": true, "whence": true, "where": true}

// Commands lists the external commands the shell script at path calls: the
// first word of every simple command, minus builtins, the functions and
// aliases it or the files it sources define, and commands it first checks
// for. It is nil when the script does not parse, or sources a file whose
// name is only known when it runs.
func Commands(env *exec.Env, path, lang string, data []byte) []string {
	c := &calls{env: env, lang: lang, dir: filepath.Dir(path), called: map[string]bool{}, defined: map[string]bool{},
		read: map[string]bool{path: true}}
	if err := c.file(data, true, 0); err != nil {
		return nil
	}
	var out []string
	for name := range c.called {
		if !c.defined[name] && !shellWords[name] && commandName.MatchString(name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

type calls struct {
	env             *exec.Env
	lang, dir       string
	called, defined map[string]bool
	read            map[string]bool
}

const maxSourced = 5

var errUnknownSource = errors.New("sources a file named when it runs")

// file collects what a script calls (only the script itself, with main)
// and defines, following the files it sources.
func (c *calls) file(data []byte, main bool, depth int) error {
	variant := syntax.LangBash
	if c.lang == "zsh" {
		variant = syntax.LangZsh
	}
	f, err := syntax.NewParser(syntax.Variant(variant)).Parse(bytes.NewReader(data), "")
	if err != nil {
		if !main {
			return errUnknownSource
		}
		return err
	}
	for _, m := range zshGuard.FindAllSubmatch(data, -1) {
		c.defined[string(m[1])] = true
	}
	var failed error
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.FuncDecl:
			if x.Name != nil {
				c.defined[x.Name.Value] = true
			}
			for _, l := range x.Names {
				c.defined[l.Value] = true
			}
		case *syntax.CallExpr:
			if err := c.call(x.Args, main, depth); err != nil && failed == nil {
				failed = err
			}
		}
		return failed == nil
	})
	return failed
}

func (c *calls) call(args []*syntax.Word, main bool, depth int) error {
	if len(args) == 0 {
		return nil
	}
	name := args[0].Lit()
	rest := args[1:]
	switch {
	case (name == "source" || name == ".") && len(rest) > 0:
		return c.source(rest[0], depth)
	case name == "alias":
		for _, a := range rest {
			if n, _, ok := strings.Cut(firstLit(a), "="); ok {
				c.defined[n] = true
			}
		}
		return nil
	case name == "autoload" || guards[name] && len(rest) > 0 && (name != "command" || strings.HasPrefix(firstLit(rest[0]), "-")):
		for _, a := range rest {
			c.defined[a.Lit()] = true
		}
		return nil
	case wrappers[name]:
		if len(rest) > 0 && !strings.HasPrefix(firstLit(rest[0]), "-") {
			return c.call(rest, main, depth)
		}
		return nil
	}
	if main && name != "" {
		c.called[name] = true
	}
	return nil
}

func firstLit(w *syntax.Word) string {
	if len(w.Parts) > 0 {
		if l, ok := w.Parts[0].(*syntax.Lit); ok {
			return l.Value
		}
	}
	return ""
}

// source reads the definitions of a sourced file; one that is not there
// defines nothing.
func (c *calls) source(w *syntax.Word, depth int) error {
	p, ok := c.static(w.Parts)
	if !ok || depth >= maxSourced {
		return errUnknownSource
	}
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		p = filepath.Join(c.env.Home, rest)
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(c.dir, p)
	}
	p = filepath.Clean(p)
	if c.read[p] {
		return nil
	}
	c.read[p] = true
	info, err := os.Stat(p)
	if err != nil {
		return nil
	}
	if !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return errUnknownSource
	}
	data, err := os.ReadFile(p) // #nosec G304 -- a file the user's own script sources
	if err != nil {
		return errUnknownSource
	}
	return c.file(data, false, depth+1)
}

// static is the text of a word made of literals, environment variables and
// the script's own directory.
func (c *calls) static(parts []syntax.WordPart) (string, bool) {
	var b strings.Builder
	for _, part := range parts {
		switch x := part.(type) {
		case *syntax.Lit:
			b.WriteString(strings.ReplaceAll(x.Value, `\ `, " "))
		case *syntax.SglQuoted:
			b.WriteString(x.Value)
		case *syntax.DblQuoted:
			s, ok := c.static(x.Parts)
			if !ok {
				return "", false
			}
			b.WriteString(s)
		default:
			s, ok := c.expansion(part)
			if !ok {
				return "", false
			}
			b.WriteString(s)
		}
	}
	return b.String(), true
}

// ownDir matches the usual spellings of a script's own directory.
var ownDir = regexp.MustCompile(`^(?:\$\{(?:0|BASH_SOURCE|BASH_SOURCE\[0\])%/\*\}|\$\(dirname (?:-- )?"?\$\{?(?:0|BASH_SOURCE|BASH_SOURCE\[0\])\}?"?\)|\$\{(?:0|\(%\):-%x)(?::[aA])?:h\})$`)

func (c *calls) expansion(part syntax.WordPart) (string, bool) {
	var b bytes.Buffer
	if err := syntax.NewPrinter().Print(&b, part); err == nil && ownDir.MatchString(b.String()) {
		return c.dir, true
	}
	p, ok := part.(*syntax.ParamExp)
	if !ok || p.Param == nil || p.Exp != nil || p.Index != nil || p.Slice != nil || p.Repl != nil || p.Length || p.Excl {
		return "", false
	}
	v := c.env.Get(p.Param.Value)
	if p.Param.Value == "HOME" && v == "" {
		v = c.env.Home
	}
	return v, v != ""
}
