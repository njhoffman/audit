package cmd

import (
	"errors"
	"io"
	"strings"

	"github.com/cpuguy83/go-md2man/v2/md2man"
	"github.com/spf13/cobra"

	"github.com/njhoffman/audit/man"
)

const (
	manBegin = "<!-- begin command reference: generated from the help spec by audit manpage -m -->\n"
	manEnd   = "<!-- end command reference -->\n"
)

func newManpageCmd(root *cobra.Command) *cobra.Command {
	var markdown bool
	c := &cobra.Command{
		Use:   "manpage",
		Short: "Print the manual page, in roff for man or as Markdown",
		Long: `Print the manual page in roff, ready for man. Its COMMAND REFERENCE is
written from the same spec as the help of each command; the rest is
man/audit.1.md. --markdown prints that Markdown source, the reference
included.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			md, err := manMarkdown(root, man.Source)
			if err != nil {
				return err
			}
			out := c.OutOrStdout()
			if markdown {
				_, err = io.WriteString(out, md)
				return err
			}
			_, err = out.Write(md2man.Render([]byte(md)))
			return err
		},
	}
	c.Flags().BoolVarP(&markdown, "markdown", "m", false, "print the Markdown source (man/audit.1.md) instead of roff")
	return c
}

// manMarkdown is src with its command reference written from the spec.
func manMarkdown(root *cobra.Command, src string) (string, error) {
	i := strings.Index(src, manBegin)
	j := strings.Index(src, manEnd)
	if i < 0 || j < i {
		return "", errors.New("man/audit.1.md lacks the command reference markers")
	}
	return src[:i+len(manBegin)] + manReference(root) + src[j:], nil
}

// mdEscaper escapes text for Markdown, and "--" so it stays two hyphens.
var mdEscaper = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "<", `\<`, ">", `\>`, "[", `\[`, "]", `\]`, "`", "\\`",
	"--", `\-\-`)

// mdWord formats one word of a usage line: command words and switches in
// bold, placeholders in italics.
func mdWord(w string, command bool) string {
	switch {
	case command:
		return "**" + mdEscaper.Replace(w) + "**"
	case strings.HasPrefix(w, "-") && len(w) > 1:
		name, val, ok := strings.Cut(w, "=")
		trail := ""
		if !ok && strings.HasSuffix(name, ",") {
			name, trail = strings.TrimSuffix(name, ","), ","
		}
		dashes := len(name) - len(strings.TrimLeft(name, "-"))
		out := "**" + strings.Repeat(`\-`, dashes) + mdEscaper.Replace(name[dashes:]) + "**" + trail
		if ok {
			out += "=_" + mdEscaper.Replace(val) + "_"
		}
		return out
	case placeholderWord(w):
		m := upperWord.FindStringSubmatchIndex(w)
		return mdEscaper.Replace(w[:m[2]]) + "_" + mdEscaper.Replace(w[m[2]:m[3]]) + "_" + mdEscaper.Replace(w[m[3]:])
	}
	return mdEscaper.Replace(w)
}

func mdLine(line string, commandWords int) string {
	fields := strings.Fields(line)
	for i, w := range fields {
		fields[i] = mdWord(w, i < commandWords)
	}
	return strings.Join(fields, " ")
}

// manReference is the COMMAND REFERENCE section: every command's summary,
// usage, arguments, switches and examples, as in its help.
func manReference(root *cobra.Command) string {
	var b strings.Builder
	b.WriteString("\n# COMMAND REFERENCE\n\n")
	b.WriteString("Each command as **audit** _COMMAND_ **\\-\\-help** shows it: its summary, usage, arguments, switches and examples. ")
	b.WriteString("The global switches are under GLOBAL OPTIONS; **audit help** _TOPIC_ describes each value a switch or an argument takes.\n\n")
	walkCommands(root, func(c *cobra.Command) {
		if !c.HasParent() {
			return
		}
		p := commandPage(c)
		words := len(strings.Fields(p.Name))
		b.WriteString("### " + mdEscaper.Replace(p.Name) + "\n\n" + mdEscaper.Replace(p.Summary) + ".\n\n")
		for _, u := range p.Usage {
			b.WriteString(mdLine(u, words) + "\n\n")
		}
		for _, r := range p.Arguments {
			name := mdLine(r.Name, 0)
			if !placeholderWord(r.Name) {
				name = "**" + mdEscaper.Replace(r.Name) + "**"
			}
			b.WriteString(name + "\n:   " + mdEscaper.Replace(r.Text) + "\n\n")
		}
		for _, r := range p.Switches {
			b.WriteString(mdLine(r.Name, 0) + "\n:   " + mdEscaper.Replace(r.Text) + "\n\n")
		}
		if len(p.Examples) > 0 {
			b.WriteString("Examples:\n\n```\n")
			for _, e := range p.Examples {
				b.WriteString(e.Cmd + "\n    " + e.Text + "\n")
			}
			b.WriteString("```\n\n")
		}
	})
	return b.String()
}
