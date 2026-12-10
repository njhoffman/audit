package scripts

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/njhoffman/audit/internal/exec"
)

func TestCommandsParsesScripts(t *testing.T) {
	dir, home := t.TempDir(), t.TempDir()
	for p, body := range map[string]string{
		filepath.Join(dir, "lib.sh"):   "libfn() { libonly; }\nsource \"$HOME/more.sh\"\n",
		filepath.Join(home, "more.sh"): "alias ll='ls -l'\nmorefn() { :; }\n",
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := &exec.Env{Vars: map[string]string{"HOME": home}, Home: home}
	for name, tc := range map[string]struct {
		lang, text string
		want       []string
	}{
		"a multi-line string is prose":     {"bash", "cat \"first\nsecond words | third\nfourth\"\nsed 's/a/b/\nfoo bar'\n", []string{"cat", "sed"}},
		"awk's functions are not commands": {"bash", "awk '\nfunction f(x) { print x }\n{ f($1) }\n'\n", []string{"awk"}},
		"sourced functions":                {"bash", "source \"$(dirname \"$0\")/lib.sh\"\nlibfn\nmorefn\nll\nrealcmd\n", []string{"dirname", "realcmd"}},
		"the same with a parameter":        {"bash", ". \"${BASH_SOURCE[0]%/*}/lib.sh\"\nlibfn; realcmd\n", []string{"realcmd"}},
		"a file named at run time":         {"bash", "source \"$LIBDIR_UNSET/x.sh\"\nsomefn\n", nil},
		"a missing sourced file":           {"bash", "[ -f ~/nope ] && . ~/nope\nrealcmd\n", []string{"realcmd"}},
		"an optional command":              {"bash", "command -v fancy >/dev/null && fancy x\nplain\n", []string{"plain"}},
		"zsh":                              {"zsh", "autoload -Uz add-hook\nadd-hook x\n(( $+commands[opt] )) && opt\nfor f in *(N); do plain $f; done\n", []string{"plain"}},
		"a syntax error":                   {"bash", "if then fi (\nfoo\n", nil},
	} {
		if got := Commands(env, filepath.Join(dir, "s"), tc.lang, []byte(tc.text)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}
