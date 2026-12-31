package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/I-invincib1e/httli/internal/runtime"
)

var CompletionCmd = &Command{
	Use:   "completion",
	Short: "Generate shell autocompletion scripts",
	Long: `Generate shell autocompletion scripts for bash, zsh, fish, or powershell.

To load completions:

Bash:
  source <(httli completion bash)

  # To load completions for each session, execute once:
  httli completion bash > ~/.httli_completion.bash
  echo 'source ~/.httli_completion.bash' >> ~/.bashrc

Zsh:
  source <(httli completion zsh)

Fish:
  httli completion fish | source

PowerShell:
  httli completion powershell | Out-String | Invoke-Expression`,
	RunE: func(args []string) error {
		if len(args) < 1 {
			fmt.Fprintf(os.Stderr, "Usage: httli completion [bash|zsh|fish|powershell]\n")
			return runtime.NewExitError(1, nil)
		}
		shell := args[0]
		topCmds := collectCommandNames(RootCmd)
		words := strings.Join(topCmds, " ")

		switch shell {
		case "bash":
			fmt.Printf(`_httli_completions() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    COMPREPLY=($(compgen -W "%s" -- "$cur"))
}
complete -F _httli_completions httli
# Add this to your shell:
# source <(httli completion bash)
`, words)
		case "zsh":
			fmt.Printf(`#compdef httli
_httli() {
    local -a commands
    commands=(%s)
    _describe 'command' commands
}
compdef _httli httli
# Add this to your shell:
# source <(httli completion zsh)
`, words)
		case "fish":
			var b strings.Builder
			for _, c := range topCmds {
				fmt.Fprintf(&b, "complete -c httli -f -n '__fish_use_subcommand' -a '%s'\n", c)
			}
			fmt.Print(b.String())
		case "powershell":
			fmt.Printf(`Register-ArgumentCompleter -CommandName httli -ScriptBlock {
    param($commandName, $wordToComplete, $cursorPosition)
    @(%s) | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
# Add this to your PowerShell profile:
# httli completion powershell | Out-String | Invoke-Expression
`, func() string {
				var quoted []string
				for _, c := range topCmds {
					quoted = append(quoted, fmt.Sprintf("'%s'", c))
				}
				return strings.Join(quoted, ", ")
			}())
		default:
			fmt.Fprintf(os.Stderr, "Unsupported shell: %s\nSupported: bash, zsh, fish, powershell\n", shell)
			return runtime.NewExitError(1, nil)
		}
		return nil
	},
}

func init() {
	RootCmd.AddCommand(CompletionCmd)
}
