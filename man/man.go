// Package man holds the Markdown source of the manual page, man/audit.1.md.
// Its command reference is generated from the help spec (audit manpage -m).
package man

import _ "embed" // the manual's source

// Source is man/audit.1.md.
//
//go:embed audit.1.md
var Source string
