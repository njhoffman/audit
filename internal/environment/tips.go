package environment

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/njhoffman/audit/internal/finding"
)

// slowInit matches startup lines that run a program or a large script whose
// work is only needed once it is used.
var slowInit = []*regexp.Regexp{
	regexp.MustCompile(`(?:^|[\s;&|])(?:\.|source|\\\.)\s+\S*nvm\.sh`),
	regexp.MustCompile(`(?:^|[\s;&|])(?:\.|source)\s+\S*/rvm/scripts/rvm`),
	regexp.MustCompile(`\$\(\s*(?:command )?(?:pyenv|rbenv|nodenv|jenv|goenv|fnm)\s+(?:init|env)\b`),
	regexp.MustCompile(`\bthefuck --alias\b`),
	regexp.MustCompile(`(?:<\(|\$\()\s*(?:kubectl|helm|gh|npm|pip|pip3|docker|rustup|poetry)\s+completions?\b`),
	regexp.MustCompile(`\bconda['"]?\s+['"]?shell\.`),
}

// lazyLoad names startup lines that could wait until their program is used.
// Indented lines are left out: they sit in a condition or in the function
// that already defers them.
func lazyLoad(s *State) []finding.Finding {
	var details []string
	for _, sc := range s.Scripts {
		if sc.Executable || sc.Function != "" || len(sc.LoadShells(s.Traced)) == 0 {
			continue
		}
		for i, line := range readLines(sc.Path) {
			if line == "" || strings.ContainsAny(line[:1], "# \t") || strings.Contains(line, "--no-use") {
				continue
			}
			for _, re := range slowInit {
				if re.MatchString(line) {
					details = append(details, fmt.Sprintf("%s:%d", sc.Path, i+1))
					break
				}
			}
		}
	}
	if len(details) == 0 {
		return nil
	}
	return []finding.Finding{{
		Severity: finding.Info, Kind: finding.Tip, Subject: "startup files", Details: details,
		Message: fmt.Sprintf("%d startup line%s %s up a program that could wait until it is used", len(details),
			plural(len(details), "", "s"), plural(len(details), "sets", "set")),
		Hint: "Define a function named like the program that loads it on first use, or save the generated completion to a file in fpath.",
	}}
}

// scatteredFiles is how many files outside an alias directory may define
// aliases before a tip suggests gathering them.
const scatteredFiles = 5

// aliasFile reports whether p is meant for aliases, by its name or folder.
func aliasFile(p string) bool {
	if strings.Contains(strings.ToLower(filepath.Base(p)), "alias") {
		return true
	}
	for part := range strings.SplitSeq(filepath.Dir(p), "/") {
		if n := strings.TrimPrefix(part, "."); n == "alias" || n == "aliases" {
			return true
		}
	}
	return false
}

// scatteredAliases suggests gathering aliases defined all over the startup
// files.
func scatteredAliases(s *State) []finding.Finding {
	n := map[string]int{}
	for key, ds := range s.definitions() {
		if !strings.HasPrefix(key, "alias:") {
			continue
		}
		for _, d := range ds {
			if len(d.shells) > 0 && !aliasFile(d.path) {
				n[d.path]++
			}
		}
	}
	if len(n) < scatteredFiles {
		return nil
	}
	var details []string
	total := 0
	for p, c := range n {
		details = append(details, fmt.Sprintf("%s: %d", p, c))
		total += c
	}
	sort.Strings(details)
	return []finding.Finding{{
		Severity: finding.Info, Kind: finding.Tip, Subject: "aliases", Details: details,
		Message: fmt.Sprintf("%d aliases are defined in %d different startup files", total, len(n)),
		Hint:    "One aliases file (or folder) that every shell sources is easier to search and to keep free of duplicates.",
	}}
}
