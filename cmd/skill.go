package cmd

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/I-invincib1e/httli/internal/collections"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/storage"
	"github.com/I-invincib1e/httli/internal/workspace"
)

const defaultAgentSkillRelPath = ".agents/skills/httli/SKILL.md"

var SkillCmd = &Command{
	Use:   "skill",
	Short: "Emit or install an AI-agent SKILL.md describing workspace collections and connections",
	Long: `Generate a compact YAML-frontmatter SKILL.md for coding agents documenting saved requests,
connection profiles (@conn), required env placeholders (names only), and token-saving flags.

Use --install to write .agents/skills/httli/SKILL.md (or pass --target <path>) for automatic agent discovery.`,
	RunE: func(args []string) error {
		pos, flagArgs := splitPositionalArgsFirst(args)
		fs := flag.NewFlagSet("httli skill", flag.ContinueOnError)
		install := fs.Bool("install", false, "Write SKILL.md into agent skill directory (.agents/skills/httli/SKILL.md)")
		target := fs.String("target", "", "Destination file or directory path when installing SKILL.md")
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		prefix := ""
		if len(pos) > 0 {
			prefix = pos[0]
		} else if fs.NArg() > 0 {
			prefix = fs.Arg(0)
		}

		ws, err := storage.ResolveWorkspace()
		if err != nil {
			return err
		}
		md, err := collections.BuildSkillMarkdownInWorkspace(ws, prefix)
		if err != nil {
			return err
		}

		if !*install && strings.TrimSpace(*target) == "" {
			fmt.Print(md)
			return nil
		}

		if err := requireWorkspaceEditorRole("install SKILL.md"); err != nil {
			return err
		}

		outPath, err := resolveSkillTargetPath(strings.TrimSpace(*target))
		if err != nil {
			return err
		}
		if err := workspace.AtomicWriteFile(outPath, []byte(md)); err != nil {
			return err
		}
		fmt.Printf("Installed Httli skill to %s\n", outPath)
		return nil
	},
}

func resolveSkillTargetPath(target string) (string, error) {
	if target == "" {
		target = filepath.FromSlash(defaultAgentSkillRelPath)
	}
	cleaned := filepath.Clean(target)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("%w: unsafe skill target path %q", domain.ErrValidation, target)
	}
	info, err := os.Stat(cleaned)
	if err == nil && info.IsDir() {
		return filepath.Join(cleaned, "SKILL.md"), nil
	}
	if !strings.EqualFold(filepath.Ext(cleaned), ".md") {
		return filepath.Join(cleaned, "SKILL.md"), nil
	}
	return cleaned, nil
}

func splitPositionalArgsFirst(args []string) (pos, flags []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			flags = append(flags, args[i:]...)
			break
		}
		pos = append(pos, a)
	}
	return pos, flags
}

func init() {
	RootCmd.AddCommand(SkillCmd)
}
