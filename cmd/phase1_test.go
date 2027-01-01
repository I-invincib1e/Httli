package cmd

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/I-invincib1e/httli/internal/auth"
	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/I-invincib1e/httli/internal/server"
	"github.com/I-invincib1e/httli/internal/store"
)

type stubRemoteRunner struct {
	lastPolicy domain.SecurityPolicy
	lastReq    domain.RunRequest
}

func (r *stubRemoteRunner) RunCollectionRequest(_ context.Context, policy domain.SecurityPolicy, req domain.RunRequest) (*domain.RunResult, error) {
	r.lastPolicy = policy
	r.lastReq = req
	body := []byte(`{"id":"u_42"}`)
	if req.Overrides != nil && req.Overrides.Shape {
		body = []byte(`{user: {id: string, secret: string}}`)
	}
	return &domain.RunResult{
		StatusCode: 200,
		Status:     "200 OK",
		Body:       body,
	}, nil
}

func (r *stubRemoteRunner) StreamCollectionRequest(context.Context, domain.SecurityPolicy, domain.RunRequest, func(domain.StreamChunk) error) (*domain.RunResult, error) {
	return nil, nil
}

func TestA3_SkillInstallAndConnectionsFallback(t *testing.T) {
	dir := t.TempDir()
	origWD, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	t.Setenv("HTTLI_HOME", filepath.Join(dir, ".httli"))

	if err := os.MkdirAll(filepath.Join(dir, ".httli"), 0700); err != nil {
		t.Fatal(err)
	}
	connsJSON := `{"connections":{"billing":{"name":"billing","base_url":"https://billing.example.com","default_env":"dev","usage":"Invoice webhooks"}}}`
	if err := os.WriteFile(filepath.Join(dir, ".httli", "connections.json"), []byte(connsJSON), 0600); err != nil {
		t.Fatal(err)
	}

	targetFile := filepath.Join(dir, ".agents", "skills", "httli", "SKILL.md")
	// 1. Runner role must block writing local files via --install.
	t.Setenv("HTTLI_ROLE", domain.RoleRunner)
	if err := SkillCmd.RunE([]string{"--install"}); err == nil {
		t.Fatal("expected LOCAL_FILES_BLOCKED when RoleRunner runs httli skill --install")
	}

	// 2. Editor role installs SKILL.md cleanly even with zero collections (via connections.json fallback).
	t.Setenv("HTTLI_ROLE", domain.RoleEditor)
	if err := SkillCmd.RunE([]string{"--install"}); err != nil {
		t.Fatalf("SkillCmd --install failed: %v", err)
	}
	data, err := os.ReadFile(targetFile)
	if err != nil {
		t.Fatalf("read installed SKILL.md: %v", err)
	}
	content := string(data)
	for _, want := range []string{"name: httli", "@<conn>/path", "--shape", "## Connections", "billing"} {
		if !strings.Contains(content, want) {
			t.Fatalf("installed SKILL.md missing %q:\n%s", want, content)
		}
	}
}

func TestA1_RemoteShapeAndExtractEndToEnd(t *testing.T) {
	ctx := context.Background()
	b64Key, _ := store.GenerateMasterKey()
	masterKey, _ := store.ParseMasterKey(b64Key)
	vault, _ := store.NewVault(masterKey)
	st, err := store.NewBoltStore(filepath.Join(t.TempDir(), "remote_a1.db"), vault, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	const secretVal = "sk_remote_a1_999"
	ws := domain.Workspace{ID: "ws_rem", Slug: "rem", Name: "Rem"}
	_ = st.CreateWorkspace(ctx, ws)
	_ = st.CreateUser(ctx, domain.User{ID: "usr_rem", Username: "remuser", SystemRole: domain.RoleViewer})
	_ = st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: ws.ID, UserID: "usr_rem", EnvName: "dev", Role: domain.RoleRunner})
	_ = st.PutCollectionRequest(ctx, ws.ID, "users", "me", domain.RequestData{
		Method: "GET", URL: "https://api.example.com/me", BearerToken: "{{REM_SEC}}",
	})

	signingKey, _ := auth.DeriveSigningKey(masterKey)
	authSvc, _ := auth.NewService(auth.Config{Store: st, SigningKey: signingKey})
	scrubber := redact.NewScrubber(redact.SecretProviderFunc(func() []string { return []string{secretVal} }))
	runner := &stubRemoteRunner{}

	srv, err := server.NewServer(server.Config{
		Store: st, Auth: authSvc, Runner: runner, Scrubber: scrubber,
		BasePolicy: domain.SecurityPolicy{
			Mode: domain.ModeServer, SSRFMode: domain.SSRFModeStrict, MaxBufferedBodyBytes: 64 * 1024,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(srv)
	defer httpSrv.Close()

	tok, _, _ := authSvc.IssueSessionToken(domain.User{ID: "usr_rem", Username: "remuser"})
	rem := remoteRunFlags{Remote: true, ServerURL: httpSrv.URL, Token: tok, Workspace: ws.Slug}

	cfgShape, err := config.ParseFlagsNoEnv([]string{"-e", "dev", "--shape"})
	if err != nil {
		t.Fatal(err)
	}
	creds, envName, safe, err := resolveRemoteRequestSettings(cfgShape, rem)
	if err != nil || safe == nil || !safe.Shape || envName != "dev" || creds.ServerURL == "" {
		t.Fatalf("resolveRemoteRequestSettings shape failed: err=%v safe=%+v", err, safe)
	}
	// Execute remote HTTP /run path end-to-end (capture stdout).
	origOut := os.Stdout
	rPipe, wPipe, _ := os.Pipe()
	os.Stdout = wPipe
	runErr := runRemoteCollectionRequest("users/me", cfgShape, rem)
	_ = wPipe.Close()
	os.Stdout = origOut
	var buf strings.Builder
	tmp := make([]byte, 1024)
	for {
		n, rErr := rPipe.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if rErr != nil {
			break
		}
	}
	_ = rPipe.Close()
	if runErr != nil {
		t.Fatalf("runRemoteCollectionRequest --shape failed: %v", runErr)
	}
	if runner.lastReq.Overrides == nil || !runner.lastReq.Overrides.Shape || runner.lastPolicy.AllowPrivilegedMutators {
		t.Fatalf("unexpected remote overrides or policy: req=%+v policy=%+v", runner.lastReq, runner.lastPolicy)
	}
	if !strings.Contains(buf.String(), "user") || strings.Contains(buf.String(), secretVal) {
		t.Fatalf("unexpected remote --shape output: %q", buf.String())
	}

	// Verify -x extract flag also propagates safely for runner role.
	cfgExt, err := config.ParseFlagsNoEnv([]string{"-e", "dev", "-x", ".id"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, safeExt, err := resolveRemoteRequestSettings(cfgExt, rem); err != nil || safeExt == nil || safeExt.Extract != ".id" {
		t.Fatalf("resolveRemoteRequestSettings -x failed: err=%v safe=%+v", err, safeExt)
	}
}
