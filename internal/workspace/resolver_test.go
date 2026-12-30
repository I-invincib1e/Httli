package workspace

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResolvePrecedence(t *testing.T) {
	homeDir := t.TempDir()
	cwdDir := t.TempDir()
	localDotHttli := filepath.Join(cwdDir, ".httli")
	if err := os.MkdirAll(localDotHttli, 0700); err != nil {
		t.Fatal(err)
	}
	envHome := filepath.Join(t.TempDir(), "env-httli")
	flagWS := filepath.Join(t.TempDir(), "flag-httli")

	// 1. Flag beats HTTLI_HOME, ./.httli, and ~/.httli
	ws, err := Resolve(ResolveOptions{
		WorkspaceFlag: flagWS,
		HttliHome:     envHome,
		CWD:           cwdDir,
		HomeDir:       homeDir,
	})
	if err != nil {
		t.Fatalf("Resolve(flag): %v", err)
	}
	if ws.Source != SourceFlag || ws.Root != flagWS {
		t.Fatalf("got source=%q root=%q, want source=%q root=%q", ws.Source, ws.Root, SourceFlag, flagWS)
	}

	// 2. HTTLI_HOME beats ./.httli and ~/.httli
	ws, err = Resolve(ResolveOptions{
		HttliHome: envHome,
		CWD:       cwdDir,
		HomeDir:   homeDir,
	})
	if err != nil {
		t.Fatalf("Resolve(env): %v", err)
	}
	if ws.Source != SourceEnv || ws.Root != envHome {
		t.Fatalf("got source=%q root=%q, want source=%q root=%q", ws.Source, ws.Root, SourceEnv, envHome)
	}

	// 3. ./.httli beats ~/.httli (when HTTLI_HOME env is unset)
	t.Setenv("HTTLI_HOME", "")
	ws, err = Resolve(ResolveOptions{
		CWD:     cwdDir,
		HomeDir: homeDir,
	})
	if err != nil {
		t.Fatalf("Resolve(local): %v", err)
	}
	if ws.Source != SourceLocal || ws.Root != localDotHttli || !ws.IsLocal {
		t.Fatalf("got source=%q root=%q isLocal=%v, want source=%q root=%q isLocal=true",
			ws.Source, ws.Root, ws.IsLocal, SourceLocal, localDotHttli)
	}

	// 4. ~/.httli fallback when no ./.httli exists
	emptyCWD := t.TempDir()
	ws, err = Resolve(ResolveOptions{
		CWD:     emptyCWD,
		HomeDir: homeDir,
	})
	if err != nil {
		t.Fatalf("Resolve(global): %v", err)
	}
	wantGlobal := filepath.Join(homeDir, ".httli")
	if ws.Source != SourceGlobal || ws.Root != wantGlobal || ws.IsLocal {
		t.Fatalf("got source=%q root=%q isLocal=%v, want source=%q root=%q isLocal=false",
			ws.Source, ws.Root, ws.IsLocal, SourceGlobal, wantGlobal)
	}
}

func TestResolve_WorkspaceFlagProjectWithNestedDotHttliAndArgsParsing(t *testing.T) {
	homeDir := t.TempDir()
	projDir := t.TempDir()
	nestedHttli := filepath.Join(projDir, ".httli")
	if err := os.MkdirAll(nestedHttli, 0700); err != nil {
		t.Fatal(err)
	}

	ws, err := Resolve(ResolveOptions{
		Args:    []string{"col", "list", "--workspace", projDir, "--format", "json"},
		HomeDir: homeDir,
	})
	if err != nil {
		t.Fatalf("Resolve with Args: %v", err)
	}
	if ws.Source != SourceFlag || ws.Root != nestedHttli {
		t.Fatalf("got source=%q root=%q, want source=%q root=%q", ws.Source, ws.Root, SourceFlag, nestedHttli)
	}

	// Verify ParseWorkspaceFlag handles --workspace=, -- stop, and errors cleanly.
	val, rem, err := ParseWorkspaceFlag([]string{"--workspace=" + projDir, "get", "--", "--workspace", "ignored"})
	if err != nil {
		t.Fatalf("ParseWorkspaceFlag: %v", err)
	}
	if val != projDir || len(rem) != 4 || rem[0] != "get" || rem[2] != "--workspace" {
		t.Fatalf("unexpected ParseWorkspaceFlag result val=%q rem=%v", val, rem)
	}

	if _, _, err := ParseWorkspaceFlag([]string{"--workspace"}); err == nil {
		t.Fatal("expected error for dangling --workspace flag")
	}
	if _, _, err := ParseWorkspaceFlag([]string{"--workspace="}); err == nil {
		t.Fatal("expected error for empty --workspace= value")
	}
}

func TestResolve_PrivateStateIsolationAndPermissions(t *testing.T) {
	homeDir := t.TempDir()
	projA := filepath.Join(t.TempDir(), "proj-a")
	projB := filepath.Join(t.TempDir(), "proj-b")

	wsA, err := Resolve(ResolveOptions{WorkspaceFlag: projA, HomeDir: homeDir, UserID: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	wsABob, err := Resolve(ResolveOptions{WorkspaceFlag: projA, HomeDir: homeDir, UserID: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	wsB, err := Resolve(ResolveOptions{WorkspaceFlag: projB, HomeDir: homeDir, UserID: "alice"})
	if err != nil {
		t.Fatal(err)
	}

	if wsA.ID != wsABob.ID {
		t.Fatalf("same workspace root should produce same Workspace.ID: %q != %q", wsA.ID, wsABob.ID)
	}
	if wsA.ID == wsB.ID {
		t.Fatalf("different workspace roots must produce distinct Workspace.IDs")
	}
	if wsA.PrivateDir == wsABob.PrivateDir {
		t.Fatalf("different UserIDs must have isolated PrivateDir paths: %q", wsA.PrivateDir)
	}
	if wsA.PrivateDir == wsB.PrivateDir {
		t.Fatalf("different workspaces must have isolated PrivateDir paths: %q", wsA.PrivateDir)
	}

	expectedParent := filepath.Join(homeDir, ".httli", "workspaces")
	if filepath.Dir(wsA.PrivateDir) != expectedParent {
		t.Fatalf("PrivateDir parent = %q, want %q", filepath.Dir(wsA.PrivateDir), expectedParent)
	}
	if len(filepath.Base(wsA.PrivateDir)) != 64 {
		t.Fatalf("expected 64-char sha256 directory name, got %q", filepath.Base(wsA.PrivateDir))
	}

	// Verify private files never live under shared workspace Root.
	if strings.HasPrefix(wsA.HistoryPath(), wsA.Root+string(filepath.Separator)) {
		t.Fatalf("history.json should not be inside shared Root %q; got %q", wsA.Root, wsA.HistoryPath())
	}
	if strings.HasPrefix(wsA.SessionsPath(), wsA.Root+string(filepath.Separator)) {
		t.Fatalf("sessions.enc should not be inside shared Root %q; got %q", wsA.Root, wsA.SessionsPath())
	}
	if wsA.ResolvePath(FileCollections) != wsA.CollectionsPath() || wsA.ResolvePath(FileHistory) != wsA.HistoryPath() {
		t.Fatalf("ResolvePath routing mismatch")
	}

	if err := wsA.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	for _, dir := range []string{wsA.Root, wsA.PrivateDir, expectedParent} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %q: %v", dir, err)
		}
		if !info.IsDir() {
			t.Fatalf("%q is not a directory", dir)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
			t.Fatalf("dir %q perm = %o, want 0700", dir, info.Mode().Perm())
		}
	}
}
