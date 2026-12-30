package cmd

import (
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/njhoffman/audit/internal/version"
)

func newCompletionCmd(root *cobra.Command) *cobra.Command {
	shells := valueSetNamed("shell").Values
	return &cobra.Command{
		Use:   "completion SHELL",
		Short: "Print the zsh, bash, fish or powershell completion script",
		Long: `Print the completion script of a shell. The zsh script is written from the
same spec as the help: commands and switches in groups of their own, each
with its description, and the values switches and arguments take, each with
its summary. The bash, fish and powershell scripts ask audit itself at Tab
time (cobra's __complete), which offers the same values. Task IDs, packages,
repos, scripts, runs, tags and backups come from the saved results in every
shell; looking them up only reads.`,
		Args:      cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		ValidArgs: shells,
		RunE: func(c *cobra.Command, args []string) error {
			out := c.OutOrStdout()
			switch args[0] {
			case "zsh":
				_, err := io.WriteString(out, zshCompletion(root))
				return err
			case "bash":
				return root.GenBashCompletionV2(out, true)
			case "fish":
				return root.GenFishCompletion(out, true)
			default:
				return root.GenPowerShellCompletionWithDesc(out)
			}
		},
	}
}

// positional is one operand of a command's Use.
type positional struct {
	Placeholder string
	Optional    bool
	Repeat      bool
}

var placeholderRE = regexp.MustCompile(`[A-Z][A-Z0-9_]*(?:[-/][A-Z][A-Z0-9_]*)*`)

// positionals parses c's operands from its Use.
func positionals(c *cobra.Command) []positional {
	args := useArgs(c)
	var out []positional
	for _, m := range placeholderRE.FindAllStringIndex(args, -1) {
		before, after := args[:m[0]], args[m[1]:]
		if strings.HasSuffix(before, ":") {
			// the optional :ASSET-GLOB of OWNER/REPO is part of its word
			continue
		}
		depth := strings.Count(before, "[") - strings.Count(before, "]")
		out = append(out, positional{
			Placeholder: args[m[0]:m[1]],
			Optional:    depth > 0,
			Repeat:      strings.HasPrefix(after, " ...") || strings.HasPrefix(after, "..."),
		})
	}
	return out
}

// fileArgs are the placeholders that complete file names.
var fileArgs = map[string]bool{"FILE": true, "PATH": true}

// registerCompletions gives cobra's __complete (bash, fish, powershell)
// the values of the spec, those of switches and of arguments, and the
// operands read from the database. The zsh script asks for the latter too.
func registerCompletions(a *app, root *cobra.Command) {
	walkCommands(root, func(c *cobra.Command) {
		var flags []*pflag.Flag
		if c.HasParent() {
			c.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) { flags = append(flags, f) })
		} else {
			c.Flags().VisitAll(func(f *pflag.Flag) { flags = append(flags, f) })
		}
		for _, f := range flags {
			if ops := flagOperands[c.CommandPath()+" --"+f.Name]; ops != nil {
				_ = c.RegisterFlagCompletionFunc(f.Name, func(_ *cobra.Command, _ []string, word string) ([]cobra.Completion, cobra.ShellCompDirective) {
					return ops.complete(a.flags.config, operandQuery{path: c.CommandPath(), word: word}), operandDirective
				})
				continue
			}
			vs := flagValueSet(c, f.Name)
			if vs == nil {
				continue
			}
			_ = c.RegisterFlagCompletionFunc(f.Name, func(*cobra.Command, []string, string) ([]cobra.Completion, cobra.ShellCompDirective) {
				return valueCompletions(root, vs), cobra.ShellCompDirectiveNoFileComp
			})
		}
		pos := positionals(c)
		if len(pos) == 0 || c.ValidArgsFunction != nil || len(c.ValidArgs) > 0 {
			return
		}
		c.ValidArgsFunction = func(c *cobra.Command, args []string, word string) ([]cobra.Completion, cobra.ShellCompDirective) {
			var p *positional
			for i := range pos {
				if i == len(args) || (pos[i].Repeat && i <= len(args)) {
					p = &pos[i]
					break
				}
			}
			switch {
			case p == nil:
				return nil, cobra.ShellCompDirectiveNoFileComp
			case argOperands[c.CommandPath()+" "+p.Placeholder] != nil:
				q := operandQuery{path: c.CommandPath(), args: args, word: word}
				if f := c.Flags().Lookup("delete"); f != nil {
					q.del = f.Value.String() == "true"
				}
				return argOperands[c.CommandPath()+" "+p.Placeholder].complete(a.flags.config, q), operandDirective
			case argValueSet(c, p.Placeholder) != nil:
				return valueCompletions(root, argValueSet(c, p.Placeholder)), cobra.ShellCompDirectiveNoFileComp
			case fileArgs[p.Placeholder]:
				return nil, cobra.ShellCompDirectiveDefault
			}
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
	})
}

// operandDirective keeps the lookups' own order: newest or most urgent first.
const operandDirective = cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveKeepOrder

func valueCompletions(root *cobra.Command, vs *valueSet) []cobra.Completion {
	out := make([]cobra.Completion, len(vs.Values))
	for i, v := range vs.Values {
		out[i] = cobra.CompletionWithDesc(v, valueSummary(root, v))
	}
	return out
}

// ---- zsh ----

// zshQuote quotes s in single quotes.
func zshQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// zshDesc escapes s for the [description] of an _arguments spec.
func zshDesc(s string) string {
	return strings.NewReplacer(`\`, `\\`, "[", `\[`, "]", `\]`).Replace(s)
}

// zshMessage is s fit for the message field of an _arguments spec.
func zshMessage(s string) string {
	s = strings.NewReplacer(`\`, "", ":", `\:`).Replace(s)
	if s == "" {
		return " "
	}
	return s
}

// zshFunc is the name of c's completion function.
func zshFunc(c *cobra.Command) string {
	return "_" + strings.NewReplacer(" ", "_", "-", "_").Replace(c.CommandPath())
}

// zshItem is a "name:description" entry of _describe.
func zshItem(name, desc string) string {
	return zshQuote(strings.ReplaceAll(name, ":", `\:`) + ":" + desc)
}

// zshFlagSpecs are the _arguments specs of c's switches.
func zshFlagSpecs(c *cobra.Command) []string {
	flags := commandFlags(c)
	if c.HasParent() {
		c.Root().PersistentFlags().VisitAll(func(f *pflag.Flag) {
			if !f.Hidden {
				flags = append(flags, f)
			}
		})
	}
	var out []string
	for _, f := range flags {
		desc := "[" + zshDesc(stripANSI(flagText(c, f))) + "]"
		long, short := "--"+f.Name, ""
		if f.Shorthand != "" {
			short = "-" + f.Shorthand
		}
		arg := ""
		repeat := strings.HasSuffix(f.Value.Type(), "Slice") || strings.HasSuffix(f.Value.Type(), "Array")
		if f.Value.Type() != "bool" {
			long += "="
			if short != "" {
				short += "+"
			}
			msg, action := strings.ToLower(flagPlaceholder(c, f)), " "
			ops := flagOperands[c.CommandPath()+" --"+f.Name]
			switch vs := flagValueSet(c, f.Name); {
			case ops != nil:
				action = "_sequence " + zshOperandsCall(ops, c) + " --" + f.Name
			case vs != nil && repeat:
				msg, action = vs.Name, "_sequence _audit_values_"+vs.Name
			case vs != nil:
				msg, action = vs.Name, "_audit_values_"+vs.Name
			case f.Name == "dir":
				action = "_directories"
			case f.Name == "config" || f.Name == "file":
				action = "_files"
			}
			arg = ":" + zshMessage(msg) + ":" + action
		}
		names := long
		if short != "" {
			names = "{" + short + "," + long + "}"
		}
		lead := ""
		switch {
		case repeat:
			lead = zshQuote("*")
		case short != "":
			lead = zshQuote("(" + strings.TrimSuffix(short, "+") + " --" + f.Name + ")")
		default:
			lead = zshQuote("(--" + f.Name + ")")
		}
		out = append(out, lead+names+zshQuote(desc+arg))
	}
	out = append(out, zshQuote("(- *)")+"{-h,--help}"+zshQuote("[Show help]"))
	if !c.HasParent() {
		out = append(out, zshQuote("(- *)")+"{-V,--version}"+zshQuote("[Print the version]"))
	}
	return out
}

// zshArgSpecs are the _arguments specs of c's operands.
func zshArgSpecs(c *cobra.Command) []string {
	sp := cmdSpecs[c.CommandPath()]
	var out []string
	for i, p := range positionals(c) {
		msg := zshMessage(sp.Args[p.Placeholder])
		if msg == " " {
			msg = strings.ToLower(p.Placeholder)
		}
		action := " "
		ops := argOperands[c.CommandPath()+" "+p.Placeholder]
		switch vs := argValueSet(c, p.Placeholder); {
		case ops != nil:
			// the space keeps _arguments from putting compadd options
			// between the function and its arguments
			action = " " + zshOperandsCall(ops, c)
		case vs != nil:
			action = "_audit_values_" + vs.Name
		case fileArgs[p.Placeholder]:
			action = "_files"
		}
		var spec string
		switch {
		case p.Repeat && p.Optional:
			spec = "*::" + msg + ":" + action
		case p.Repeat:
			spec = "*:" + msg + ":" + action
		case p.Optional:
			spec = fmt.Sprintf("%d::%s:%s", i+1, msg, action)
		default:
			spec = fmt.Sprintf("%d:%s:%s", i+1, msg, action)
		}
		out = append(out, zshQuote(spec))
	}
	return out
}

// zshOperandsCall is the action that completes c's operands of kind ops. The
// command is COMMAND/SUB: _arguments evaluates actions, so a space would
// need quoting that survives it.
func zshOperandsCall(ops *operandSet, c *cobra.Command) string {
	path := strings.TrimPrefix(c.CommandPath(), "audit ")
	return "_audit_operands " + ops.Name + " " + strings.ReplaceAll(path, " ", "/")
}

// zshOperandsFunc asks audit at Tab time for operands from its database,
// through the __complete that bash and fish use.
const zshOperandsFunc = `# _audit_operands GROUP COMMAND/SUB [--SWITCH]: what audit's saved results offer there.
_audit_operands() {
  local group=$1 line value desc
  local -a cmd=(${(s:/:)2}) typed items
  if [[ $3 == --* ]]; then
    typed=($3)
    shift 3
  else
    (( CURRENT > 2 )) && typed=("${(@Q)words[2,CURRENT-1]}")
    shift 2
  fi
  # Only a typed manager: changes the list; the rest zsh matches itself.
  local word=
  [[ $PREFIX == *:* ]] && word=${(Q)PREFIX}
  for line in "${(@f)$(command audit __complete "${cmd[@]}" "${typed[@]}" "$word" 2>/dev/null)}"; do
    [[ $line == *$'\t'* ]] || continue
    value=${line%%$'\t'*} desc=${line#*$'\t'}
    items+=("${${value//\\/\\\\}//:/\\:}:$desc")
  done
  if (( ! $#items )); then
    _message "no saved ${group//-/ }"
    return 1
  fi
  _describe -V -t $group ${group//-/ } items "$@"
}

`

// zshCompletion is the zsh completion script, written from the spec.
func zshCompletion(root *cobra.Command) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	w("#compdef audit\n")
	w("# zsh completion for audit %s, generated by audit completion zsh from the spec its help comes\n", version.String())
	w("# from. Commands and switches are in groups of their own, each with its help's summary; the\n")
	w("# values switches and arguments take have theirs, and a page of their own: audit help VALUE.\n")
	w("# Each command sets the context complete:audit-COMMAND-SUB:, which fzf-tab's previews read.\n\n")

	for _, vs := range valueSets {
		w("# %s\n_audit_values_%s() {\n  local -a values=(\n", vs.Summary, vs.Name)
		for _, v := range vs.Values {
			w("    %s\n", zshItem(v, valueSummary(root, v)))
		}
		w("  )\n  _describe -t %s %s values \"$@\"\n}\n\n", vs.Name, zshQuote(vs.Name))
	}

	b.WriteString(zshOperandsFunc)

	walkCommands(root, func(c *cobra.Command) {
		if c.Name() == "help" {
			zshHelpFunc(&b, root)
			return
		}
		subs := visibleCommands(c)
		w("# %s - %s\n%s() {\n", c.CommandPath(), c.Short, zshFunc(c))
		w("  local curcontext=$curcontext state state_descr line ret=1\n  local -A opt_args\n")
		w("  _arguments -C -s -S : \\\n")
		for _, s := range zshFlagSpecs(c) {
			w("    %s \\\n", s)
		}
		if len(subs) > 0 {
			w("    %s \\\n    %s && ret=0\n", zshQuote("(-): :->command"), zshQuote("(-)*:: :->argument"))
			w("  case $state in\n    (command)\n      local -a commands=(\n")
			for _, s := range subs {
				w("        %s\n", zshItem(s.Name(), s.Short))
			}
			w("      )\n      _describe -t commands %s commands && ret=0\n      ;;\n", zshQuote(c.CommandPath()+" command"))
			w("    (argument)\n      curcontext=${curcontext%%:*:*}:%s-$words[1]:\n      case $words[1] in\n",
				strings.ReplaceAll(c.CommandPath(), " ", "-"))
			for _, s := range subs {
				w("        (%s) %s && ret=0 ;;\n", strings.Join(append([]string{s.Name()}, s.Aliases...), "|"), zshFunc(s))
			}
			w("        (*) _message 'no more arguments' ;;\n      esac\n      ;;\n  esac\n")
		} else {
			for _, s := range zshArgSpecs(c) {
				w("    %s \\\n", s)
			}
			w("    && ret=0\n")
		}
		w("  return ret\n}\n\n")
	})

	w("if [[ $zsh_eval_context[-1] == loadautofunc ]]; then\n  _audit \"$@\"\nelse\n  compdef _audit audit\nfi\n")
	return b.String()
}

// zshHelpFunc writes the completion of audit help: commands and topics in
// groups of their own, then the subcommands of the command typed.
func zshHelpFunc(b *strings.Builder, root *cobra.Command) {
	w := func(format string, args ...any) { fmt.Fprintf(b, format, args...) }
	w("# audit help - %s\n_audit_help() {\n  local ret=1\n  local -a commands topics\n", root.Name())
	w("  case ${(j: :)words[2,CURRENT-1]} in\n")
	walkCommands(root, func(c *cobra.Command) {
		subs := visibleCommands(c)
		if len(subs) == 0 || c.Name() == "help" {
			return
		}
		key := strings.TrimPrefix(strings.TrimPrefix(c.CommandPath(), "audit"), " ")
		if key == "" {
			key = "''"
		} else {
			key = zshQuote(key)
		}
		w("    (%s)\n      commands=(\n", key)
		for _, s := range subs {
			if s.Name() == "help" {
				continue
			}
			w("        %s\n", zshItem(s.Name(), s.Short))
		}
		w("      )\n")
		if c == root {
			w("      topics=(\n")
			for _, name := range topicNames() {
				w("        %s\n", zshItem(name, topicSummary(name)))
			}
			w("      )\n")
		}
		w("      ;;\n")
	})
	w("  esac\n")
	w("  (( $#commands )) && _describe -t commands 'audit command' commands && ret=0\n")
	w("  (( $#topics )) && _describe -t topics 'audit help topic' topics && ret=0\n")
	w("  return ret\n}\n\n")
}
