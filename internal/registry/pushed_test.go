package registry

import (
	"testing"

	"github.com/njhoffman/audit/internal/exec"
	"github.com/njhoffman/audit/internal/packages"
)

// A package without a release for over a year has its repository's last
// push looked up, once per description.
func TestLookupPushedAt(t *testing.T) {
	c, _, _ := newClient(t)
	f := &exec.Fake{}
	f.AddOutput(`{"pushed_at":"2026-11-30T00:00:00Z","archived":true}`, "gh", "api", "repos/BurntSushi/toml")
	c.Env = &exec.Env{Runner: f}
	p := packages.Package{Manager: "go", Name: "tomlv", Version: "v1.0.0", Source: "go", Ident: "github.com/BurntSushi/toml"}
	m, _, err := c.Lookup(ctx, p, nil, true)
	if err != nil || m.PushedAt.Format("2006-01-02") != "2026-11-30" {
		t.Errorf("go: %+v %v", m, err)
	}
	rg := packages.Package{Manager: "cargo", Name: "ripgrep", Version: "14.1.0", Source: "crates.io"}
	f.AddOutput(`{"pushed_at":"2026-12-01T00:00:00Z","archived":false}`, "gh", "api", "repos/BurntSushi/ripgrep")
	m, described, err := c.Lookup(ctx, rg, nil, true)
	if err != nil || !described || m.PushedAt.Format("2006-01-02") != "2026-12-01" || m.Archived {
		t.Errorf("a quiet crate: %+v %v %v", m, described, err)
	}
	c.Env = nil
	if m, _, err := c.Lookup(ctx, rg, nil, true); err != nil || !m.PushedAt.IsZero() || m.Description == "" {
		t.Errorf("without gh the rest still comes: %+v %v", m, err)
	}
}
