package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/redact"
	"github.com/I-invincib1e/httli/internal/store"
)

func TestP0_OIDCStrictSchemeAndSSRFEnforcement(t *testing.T) {
	ctx := context.Background()
	st, _ := newTestAuthEnv(t, nil)
	_, _ = rsa.GenerateKey(rand.Reader, 2048)

	b64Key, _ := store.GenerateMasterKey()
	masterKey, _ := store.ParseMasterKey(b64Key)
	signingKey, _ := DeriveSigningKey(masterKey)

	// 1. Default AllowInsecureHTTP=false must reject http:// OIDC issuer in NewService.
	if _, err := NewService(Config{
		Store:      st,
		SigningKey: signingKey,
		OIDC: &OIDCConfig{
			Issuer:       "http://idp.example.com",
			ClientID:     "cli",
			ClientSecret: redact.NewSecretString("sec"),
			RedirectURL:  "http://localhost/cb",
		},
	}); err == nil {
		t.Fatal("expected NewService to reject http:// issuer when AllowInsecureHTTP is false")
	}

	// 2. Default strict OIDC HTTPClient built by NewService must block loopback/private SSRF discovery.
	idpHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 "https://127.0.0.1",
			"authorization_endpoint": "https://127.0.0.1/auth",
			"token_endpoint":         "https://127.0.0.1/token",
			"jwks_uri":               "https://127.0.0.1/jwks",
		})
	}))
	defer idpHTTP.Close()

	_, svcStrict := newTestAuthEnv(t, &OIDCConfig{
		Issuer:      strings.Replace(idpHTTP.URL, "http://", "https://", 1),
		ClientID:    "cli",
		RedirectURL: "http://localhost/cb",
	})
	if _, _, err := svcStrict.StartOIDCLogin(ctx); err == nil {
		t.Fatal("expected strict OIDC SafeClientBuilder to block loopback SSRF discovery target")
	}

	// 3. Even with AllowInsecureHTTP=false and custom TLS client, discovery returning http:// token_endpoint must fail.
	var badIDPURL string
	badIDP := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 badIDPURL,
			"authorization_endpoint": "http://169.254.169.254/auth",
			"token_endpoint":         "http://169.254.169.254/token",
			"jwks_uri":               "http://169.254.169.254/jwks",
		})
	}))
	defer badIDP.Close()
	badIDPURL = badIDP.URL

	_, svcTLS := newTestAuthEnv(t, &OIDCConfig{
		Issuer:      badIDP.URL,
		ClientID:    "cli",
		RedirectURL: "http://localhost/cb",
		HTTPClient:  badIDP.Client(),
	})
	if _, _, err := svcTLS.StartOIDCLogin(ctx); err == nil || !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on http:// endpoint in discovery doc, got %v", err)
	}
}

func TestP0_VerifiedPolicyAndSessionCookie(t *testing.T) {
	ctx := context.Background()
	st, svc := newTestAuthEnv(t, nil)

	_ = st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_p0", Slug: "p0", Name: "P0"})
	_ = st.CreateUser(ctx, domain.User{ID: "usr_run", Username: "runner1", SystemRole: domain.RoleViewer})
	_ = st.CreateUser(ctx, domain.User{ID: "usr_ed", Username: "editor1", SystemRole: domain.RoleViewer})
	_ = st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_p0", UserID: "usr_run", EnvName: "prod", Role: domain.RoleRunner})
	_ = st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_p0", UserID: "usr_ed", EnvName: "dev", Role: domain.RoleEditor})

	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }

	runnerTok, exp, err := svc.IssueSessionToken(domain.User{ID: "usr_run", Username: "runner1"})
	if err != nil {
		t.Fatalf("IssueSessionToken: %v", err)
	}
	runnerID, err := svc.AuthenticateBearer(ctx, "Bearer "+runnerTok)
	if err != nil {
		t.Fatalf("AuthenticateBearer runner: %v", err)
	}

	vp, err := svc.AuthorizeEnvPolicy(ctx, runnerID, "ws_p0", "prod", PermRun, domain.SecurityPolicy{
		AllowLocalFiles: true,
		SSRFMode:        domain.SSRFModeOff,
	})
	if err != nil {
		t.Fatalf("AuthorizeEnvPolicy runner: %v", err)
	}
	if vp.Actor().Role != domain.RoleRunner || vp.Policy().AllowPrivilegedMutators || vp.Policy().AllowLocalFiles || vp.Policy().SSRFMode != domain.SSRFModeStrict {
		t.Fatalf("unexpected locked policy for runner: actor=%+v policy=%+v", vp.Actor(), vp.Policy())
	}
	if _, err := svc.AuthorizeEnvPolicy(ctx, runnerID, "ws_p0", "prod", PermRunMutate, domain.SecurityPolicy{}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for runner PermRunMutate, got %v", err)
	}

	// Session cookie sealing, verification, tamper rejection, and expiry.
	sealed, err := svc.SealSessionCookie(runnerTok, exp)
	if err != nil {
		t.Fatalf("SealSessionCookie: %v", err)
	}
	opened, err := svc.OpenSessionCookie(sealed)
	if err != nil || opened != runnerTok {
		t.Fatalf("OpenSessionCookie mismatch: got=%q err=%v", opened, err)
	}
	if _, err := svc.OpenSessionCookie(sealed[:len(sealed)-2] + "zz"); err == nil {
		t.Fatal("expected tampered session cookie to fail")
	}
	now = exp.Add(time.Minute)
	if _, err := svc.OpenSessionCookie(sealed); err == nil {
		t.Fatal("expected expired session cookie to fail")
	}
}
