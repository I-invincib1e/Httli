package storage

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/I-invincib1e/httli/internal/workspace"
)

func TestResolveWorkspace_DoesNotReparseRawOSArgs(t *testing.T) {
	root := t.TempDir()
	workDir := filepath.Join(root, "work")
	homeDir := filepath.Join(root, "home")
	localDotHttli := filepath.Join(workDir, ".httli")
	for _, d := range []string{localDotHttli, homeDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("HTTLI_HOME", "")

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})

	origArgs := os.Args
	origDir := WorkspaceDir()
	t.Cleanup(func() {
		os.Args = origArgs
		SetWorkspaceDir(origDir)
	})

	for _, spoofed := range [][]string{
		{"httli", "login", "--workspace", "acme"},
		{"httli", "server", "serve", "--workspace=acme"},
	} {
		SetWorkspaceDir("")
		os.Args = spoofed

		ws, err := ResolveWorkspace()
		if err != nil {
			t.Fatalf("ResolveWorkspace(%v): %v", spoofed, err)
		}
		if ws.Source == workspace.SourceFlag {
			t.Fatalf("ResolveWorkspace(%v) hijacked by raw os.Args: got source=%q root=%q", spoofed, ws.Source, ws.Root)
		}
		if ws.Root != localDotHttli {
			t.Fatalf("ResolveWorkspace(%v) root = %q, want %q", spoofed, ws.Root, localDotHttli)
		}
	}
}

func TestResolveWorkspace_SetWorkspaceDirOverrides(t *testing.T) {
	root := t.TempDir()
	workDir := filepath.Join(root, "work")
	homeDir := filepath.Join(root, "home")
	envDir := filepath.Join(root, "env-home")
	overrideDir := filepath.Join(root, "flag-ws")
	localDotHttli := filepath.Join(workDir, ".httli")
	for _, d := range []string{localDotHttli, homeDir, envDir, overrideDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("HTTLI_HOME", envDir)

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})

	origDir := WorkspaceDir()
	t.Cleanup(func() {
		SetWorkspaceDir(origDir)
	})

	SetWorkspaceDir(overrideDir)
	ws, err := ResolveWorkspace()
	if err != nil {
		t.Fatalf("ResolveWorkspace with SetWorkspaceDir: %v", err)
	}
	if ws.Source != workspace.SourceFlag || ws.Root != overrideDir {
		t.Fatalf("got source=%q root=%q, want source=%q root=%q", ws.Source, ws.Root, workspace.SourceFlag, overrideDir)
	}

	SetWorkspaceDir("")
	ws, err = ResolveWorkspace()
	if err != nil {
		t.Fatalf("ResolveWorkspace after reset: %v", err)
	}
	if ws.Source != workspace.SourceEnv || ws.Root != envDir {
		t.Fatalf("got source=%q root=%q, want source=%q root=%q", ws.Source, ws.Root, workspace.SourceEnv, envDir)
	}
}
