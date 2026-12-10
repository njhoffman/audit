package environment

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/njhoffman/audit/internal/finding"
)

func TestLazyLoadTip(t *testing.T) {
	env, _, home := testEnv(t)
	rc := writeFile(t, filepath.Join(home, ".zshrc"), `[ -s "$NVM_DIR/nvm.sh" ] && \. "$NVM_DIR/nvm.sh"
[ -s x ] && . "$NVM_DIR/nvm.sh" --no-use
eval "$(pyenv init -)"
# eval "$(rbenv init -)"
node() {
  . "$NVM_DIR/nvm.sh"
}
source <(kubectl completion zsh)
export PATH=/usr/bin
`)
	off := writeFile(t, filepath.Join(home, "off.zsh"), "eval \"$(pyenv init -)\"\n")
	traced := map[string]bool{"zsh": true, "bash": true}
	s := &State{Env: env, Traced: traced, Scripts: []Script{
		{Path: rc, Dialect: DialectZsh, LoadedBy: []string{"zsh"}}, {Path: off, Dialect: DialectZsh}}}
	fs := byCheck(analyze(s), "tip.lazy_load")
	if len(fs) != 1 || fmt.Sprint(fs[0].Details) != fmt.Sprintf("[%s:1 %s:3 %s:8]", rc, rc, rc) || fs[0].Kind != finding.Tip {
		t.Errorf("%+v", fs)
	}
}

func TestScatteredAliasesTip(t *testing.T) {
	env, _, home := testEnv(t)
	s := &State{Env: env}
	for i := range scatteredFiles - 1 {
		s.Scripts = append(s.Scripts, Script{Path: writeFile(t, filepath.Join(home, fmt.Sprintf("f%d.sh", i)), fmt.Sprintf("alias a%d=x\n", i)), Dialect: DialectSh})
	}
	s.Scripts = append(s.Scripts, Script{Path: writeFile(t, filepath.Join(home, "aliases", "git.sh"), "alias g=git\n"), Dialect: DialectSh})
	if fs := byCheck(analyze(s), "tip.scattered_aliases"); len(fs) != 0 {
		t.Errorf("an aliases folder is not scattered: %+v", fs)
	}
	s.defs = nil
	s.Scripts = append(s.Scripts, Script{Path: writeFile(t, filepath.Join(home, "last.sh"), "alias z=x\nalias y=x\n"), Dialect: DialectSh})
	if fs := byCheck(analyze(s), "tip.scattered_aliases"); len(fs) != 1 || len(fs[0].Details) != scatteredFiles {
		t.Errorf("%+v", fs)
	}
}
