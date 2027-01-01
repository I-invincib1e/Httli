package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/store"
)

func newTestAuthEnv(t *testing.T, oidcCfg *OIDCConfig) (*store.BoltStore, *Service) {
	t.Helper()
	b64Key, err := store.GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	masterKey, err := store.ParseMasterKey(b64Key)
	if err != nil {
		t.Fatalf("ParseMasterKey: %v", err)
	}
	vault, err := store.NewVault(masterKey)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	dir := t.TempDir()
	st, err := store.NewBoltStore(filepath.Join(dir, "test.db"), vault, nil)
	if err != nil {
		t.Fatalf("NewBoltStore: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	signingKey, err := DeriveSigningKey(masterKey)
	if err != nil {
		t.Fatalf("DeriveSigningKey: %v", err)
	}

	svc, err := NewService(Config{
		Store:      st,
		SigningKey: signingKey,
		Argon2: &Argon2Params{
			Memory:      8 * 1024,
			Iterations:  1,
			Parallelism: 1,
			SaltLength:  16,
			KeyLength:   32,
		},
		OIDC: oidcCfg,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return st, svc
}

func TestArgon2idPasswordHashing(t *testing.T) {
	hash, err := HashPasswordWithParams("correct-horse-battery-staple", Argon2Params{
		Memory:      8 * 1024,
		Iterations:  2,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	})
	if err != nil {
		t.Fatalf("HashPasswordWithParams: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected PHC hash format: %q", hash)
	}

	ok, err := VerifyPassword("correct-horse-battery-staple", hash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword valid failed: ok=%v, err=%v", ok, err)
	}
	ok, err = VerifyPassword("wrong-password", hash)
	if err != nil || ok {
		t.Fatalf("VerifyPassword wrong password should be false, got ok=%v, err=%v", ok, err)
	}
	if _, err := HashPassword(""); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation on empty password, got %v", err)
	}
	if ok, err := VerifyPassword("x", "$bcrypt$invalid"); err == nil || ok {
		t.Fatalf("expected error on unsupported hash format, got ok=%v, err=%v", ok, err)
	}
}

func TestPerEnvRBACMatrix(t *testing.T) {
	ctx := context.Background()
	st, svc := newTestAuthEnv(t, nil)

	if err := st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_1", Slug: "ws1", Name: "WS1"}); err != nil {
		t.Fatalf("CreateWorkspace: %v", err)
	}
	if err := st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_2", Slug: "ws2", Name: "WS2"}); err != nil {
		t.Fatalf("CreateWorkspace 2: %v", err)
	}

	roles := []string{domain.RoleOwner, domain.RoleAdmin, domain.RoleEditor, domain.RoleRunner, domain.RoleViewer}
	perms := []Permission{
		PermCollectionRead,
		PermRun,
		PermRunMutate,
		PermSecretReadMetadata,
		PermSecretReadPlaintext,
		PermSecretWrite,
		PermAdminSecret,
		PermAuditRead,
		PermMembershipManage,
	}

	expected := map[string]map[Permission]bool{
		domain.RoleOwner: {
			PermCollectionRead: true, PermRun: true, PermRunMutate: true,
			PermSecretReadMetadata: true, PermSecretReadPlaintext: true, PermSecretWrite: true,
			PermAdminSecret: true, PermAuditRead: true, PermMembershipManage: true,
		},
		domain.RoleAdmin: {
			PermCollectionRead: true, PermRun: true, PermRunMutate: true,
			PermSecretReadMetadata: true, PermSecretReadPlaintext: true, PermSecretWrite: true,
			PermAdminSecret: true, PermAuditRead: true, PermMembershipManage: true,
		},
		domain.RoleEditor: {
			PermCollectionRead: true, PermRun: true, PermRunMutate: true,
			PermSecretReadMetadata: true, PermSecretReadPlaintext: true, PermSecretWrite: true,
			PermAdminSecret: false, PermAuditRead: false, PermMembershipManage: false,
		},
		domain.RoleRunner: {
			PermCollectionRead: true, PermRun: true, PermRunMutate: false,
			PermSecretReadMetadata: false, PermSecretReadPlaintext: false, PermSecretWrite: false,
			PermAdminSecret: false, PermAuditRead: false, PermMembershipManage: false,
		},
		domain.RoleViewer: {
			PermCollectionRead: true, PermRun: false, PermRunMutate: false,
			PermSecretReadMetadata: false, PermSecretReadPlaintext: false, PermSecretWrite: false,
			PermAdminSecret: false, PermAuditRead: false, PermMembershipManage: false,
		},
	}

	// Verify exact permission matrix for every role in dev and prod.
	for _, r := range roles {
		uid := "usr_" + r
		if err := st.CreateUser(ctx, domain.User{ID: uid, Username: uid, SystemRole: domain.RoleViewer}); err != nil {
			t.Fatalf("CreateUser %s: %v", uid, err)
		}
		if err := st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: uid, EnvName: "dev", Role: r}); err != nil {
			t.Fatalf("SetEnvMembership dev: %v", err)
		}
		// Give everyone viewer in prod to ensure dev role does NOT bleed into prod!
		if err := st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: uid, EnvName: "prod", Role: domain.RoleViewer}); err != nil {
			t.Fatalf("SetEnvMembership prod: %v", err)
		}
		tok, _, err := svc.IssueSessionToken(domain.User{ID: uid, Username: uid, SystemRole: domain.RoleViewer})
		if err != nil {
			t.Fatalf("IssueSessionToken: %v", err)
		}
		id, err := svc.AuthenticateBearer(ctx, "Bearer "+tok)
		if err != nil {
			t.Fatalf("AuthenticateBearer: %v", err)
		}

		for _, perm := range perms {
			_, err := svc.AuthorizeEnv(ctx, id, "ws_1", "dev", perm)
			want := expected[r][perm]
			if want && err != nil {
				t.Fatalf("role=%s env=dev perm=%s: expected allow, got %v", r, perm, err)
			}
			if !want && !errors.Is(err, domain.ErrForbidden) {
				t.Fatalf("role=%s env=dev perm=%s: expected ErrForbidden, got %v", r, perm, err)
			}

			// In prod, everyone is viewer regardless of their dev role.
			_, prodErr := svc.AuthorizeEnv(ctx, id, "ws_1", "prod", perm)
			wantProd := expected[domain.RoleViewer][perm]
			if wantProd && prodErr != nil {
				t.Fatalf("role=%s env=prod perm=%s: expected allow, got %v", r, perm, prodErr)
			}
			if !wantProd && !errors.Is(prodErr, domain.ErrForbidden) {
				t.Fatalf("role=%s env=prod perm=%s: expected ErrForbidden, got %v", r, perm, prodErr)
			}
		}
	}

	// Wildcard "*" fallback with exact lower override in prod.
	if err := st.CreateUser(ctx, domain.User{ID: "usr_mixed", Username: "mixed", SystemRole: domain.RoleViewer}); err != nil {
		t.Fatalf("CreateUser mixed: %v", err)
	}
	_ = st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_mixed", EnvName: "*", Role: domain.RoleEditor})
	_ = st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_mixed", EnvName: "prod", Role: domain.RoleRunner})

	mixedJWT, _, _ := svc.IssueSessionToken(domain.User{ID: "usr_mixed", Username: "mixed"})
	mixedID, err := svc.AuthenticateBearer(ctx, "Bearer "+mixedJWT)
	if err != nil {
		t.Fatalf("AuthenticateBearer mixed: %v", err)
	}

	if actor, err := svc.AuthorizeEnv(ctx, mixedID, "ws_1", "staging", PermSecretWrite); err != nil || actor.Role != domain.RoleEditor {
		t.Fatalf("expected wildcard editor in staging, got actor=%+v err=%v", actor, err)
	}
	if actor, err := svc.AuthorizeEnv(ctx, mixedID, "ws_1", "prod", PermRun); err != nil || actor.Role != domain.RoleRunner {
		t.Fatalf("expected runner in prod, got actor=%+v err=%v", actor, err)
	}
	if _, err := svc.AuthorizeEnv(ctx, mixedID, "ws_1", "prod", PermRunMutate); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on PermRunMutate in prod, got %v", err)
	}
	if _, err := svc.AuthorizeEnv(ctx, mixedID, "ws_1", "prod", PermSecretReadMetadata); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on PermSecretReadMetadata in prod, got %v", err)
	}

	// Verify SecurityPolicyForRole invariant.
	runnerPol := SecurityPolicyForRole(domain.RoleRunner, domain.SecurityPolicy{AllowLocalFiles: true, AllowProcessEnv: true, AllowInsecureTLS: true, SSRFMode: domain.SSRFModeOff})
	if runnerPol.AllowLocalFiles || runnerPol.AllowProcessEnv || runnerPol.AllowInsecureTLS || runnerPol.AllowPrivilegedMutators || runnerPol.SSRFMode != domain.SSRFModeStrict || runnerPol.Mode != domain.ModeServer {
		t.Fatalf("SecurityPolicyForRole leaked unsafe settings: %+v", runnerPol)
	}
}

func TestScopedPATLifecycleAndMixedRoles(t *testing.T) {
	ctx := context.Background()
	st, svc := newTestAuthEnv(t, nil)

	pwHash, err := svc.HashPassword("s3cret-pass")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := st.CreateUser(ctx, domain.User{ID: "usr_ci", Username: "ci", PasswordHash: pwHash, SystemRole: domain.RoleViewer}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_a", Slug: "wsa", Name: "WSA"}); err != nil {
		t.Fatalf("CreateWorkspace A: %v", err)
	}
	if err := st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_b", Slug: "wsb", Name: "WSB"}); err != nil {
		t.Fatalf("CreateWorkspace B: %v", err)
	}
	_ = st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_a", UserID: "usr_ci", EnvName: "dev", Role: domain.RoleEditor})
	_ = st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_a", UserID: "usr_ci", EnvName: "prod", Role: domain.RoleRunner})

	loginRes, err := svc.LoginPassword(ctx, "ci", "s3cret-pass")
	if err != nil {
		t.Fatalf("LoginPassword: %v", err)
	}
	callerID, err := svc.AuthenticateBearer(ctx, "Bearer "+loginRes.AccessToken)
	if err != nil {
		t.Fatalf("AuthenticateBearer session: %v", err)
	}

	// Privilege escalation attempt: runner in prod cannot mint editor PAT in prod.
	if _, _, err := svc.CreatePAT(ctx, callerID, CreatePATRequest{
		WorkspaceID: "ws_a",
		Name:        "escalate",
		EnvRoles:    map[string]string{"dev": domain.RoleEditor, "prod": domain.RoleEditor},
	}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on PAT privilege escalation in prod, got %v", err)
	}

	// Valid mixed-role PAT: editor in dev, runner in prod.
	rawPAT, rec, err := svc.CreatePAT(ctx, callerID, CreatePATRequest{
		WorkspaceID: "ws_a",
		Name:        "deploy-ci",
		EnvRoles:    map[string]string{"dev": domain.RoleEditor, "prod": domain.RoleRunner},
		ExpiresIn:   time.Hour,
	})
	if err != nil {
		t.Fatalf("CreatePAT: %v", err)
	}
	if !strings.HasPrefix(rawPAT, PATPrefix) || rec.TokenHash != HashToken(rawPAT) {
		t.Fatalf("unexpected PAT format or hash mismatch")
	}

	patID, err := svc.AuthenticateBearer(ctx, "Bearer "+rawPAT)
	if err != nil {
		t.Fatalf("AuthenticateBearer PAT: %v", err)
	}

	// dev -> editor allowed to write secrets and mutate runs
	if actor, err := svc.AuthorizeEnv(ctx, patID, "ws_a", "dev", PermSecretWrite); err != nil || actor.Role != domain.RoleEditor || actor.TokenID != rec.ID {
		t.Fatalf("PAT dev PermSecretWrite failed: actor=%+v err=%v", actor, err)
	}
	// prod -> runner allowed to run, FORBIDDEN to mutate or read/write secrets
	if actor, err := svc.AuthorizeEnv(ctx, patID, "ws_a", "prod", PermRun); err != nil || actor.Role != domain.RoleRunner {
		t.Fatalf("PAT prod PermRun failed: actor=%+v err=%v", actor, err)
	}
	for _, forbidden := range []Permission{PermRunMutate, PermSecretReadMetadata, PermSecretReadPlaintext, PermSecretWrite, PermAuditRead} {
		if _, err := svc.AuthorizeEnv(ctx, patID, "ws_a", "prod", forbidden); !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("PAT prod %s: expected ErrForbidden, got %v", forbidden, err)
		}
	}
	// Cross-workspace isolation
	if _, err := svc.AuthorizeEnv(ctx, patID, "ws_b", "dev", PermRun); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("PAT cross-workspace: expected ErrForbidden, got %v", err)
	}

	// Demoting user's membership caps active PAT effective role immediately.
	_ = st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_a", UserID: "usr_ci", EnvName: "dev", Role: domain.RoleViewer})
	if _, err := svc.AuthorizeEnv(ctx, patID, "ws_a", "dev", PermSecretWrite); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected PAT capped by demoted membership, got %v", err)
	}

	// Revocation blocks authentication.
	if err := st.RevokeToken(ctx, rec.ID); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if _, err := svc.AuthenticateBearer(ctx, "Bearer "+rawPAT); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for revoked PAT, got %v", err)
	}
}

func TestSessionJWTTamperingAndExpiry(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	st, svc := newTestAuthEnv(t, nil)
	svc.now = func() time.Time { return now }

	_ = st.CreateUser(ctx, domain.User{ID: "usr_jwt", Username: "jwtuser", SystemRole: domain.RoleEditor})
	tok, _, err := svc.IssueSessionToken(domain.User{ID: "usr_jwt", Username: "jwtuser", SystemRole: domain.RoleEditor})
	if err != nil {
		t.Fatalf("IssueSessionToken: %v", err)
	}

	if _, err := svc.AuthenticateBearer(ctx, "Bearer "+tok); err != nil {
		t.Fatalf("valid JWT rejected: %v", err)
	}

	// Tamper signature
	parts := strings.Split(tok, ".")
	parts[2] = parts[2][:len(parts[2])-2] + "aa"
	if _, err := svc.VerifySessionToken(strings.Join(parts, ".")); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on tampered JWT, got %v", err)
	}

	// alg: none attack
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	if _, err := svc.VerifySessionToken(noneHdr + "." + parts[1] + "."); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on alg=none JWT, got %v", err)
	}

	// Expiry check
	now = now.Add(24 * time.Hour)
	if _, err := svc.VerifySessionToken(tok); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on expired JWT, got %v", err)
	}
}

func TestOIDCPKCEFlowDiscoveryAndJWKS(t *testing.T) {
	ctx := context.Background()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	var mu sync.Mutex
	activeAlg := "RS256"
	activeKid := "rsa-1"
	forcedNonce := ""
	forcedAud := "httli-client"
	issuedChallenges := make(map[string]string) // code -> code_challenge
	issuedNonces := make(map[string]string)     // code -> nonce

	var idpURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":                                idpURL,
			"authorization_endpoint":                idpURL + "/authorize",
			"token_endpoint":                        idpURL + "/token",
			"jwks_uri":                              idpURL + "/jwks.json",
			"id_token_signing_alg_values_supported": []string{"RS256", "ES256"},
		})
	})
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		rsaJWK := jwkKey{
			Kty: "RSA", Use: "sig", Kid: "rsa-1", Alg: "RS256",
			N: base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
			E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
		}
		ecJWK := jwkKey{
			Kty: "EC", Use: "sig", Kid: "ec-1", Alg: "ES256", Crv: "P-256",
			X: base64.RawURLEncoding.EncodeToString(pad32(ecKey.X.Bytes())),
			Y: base64.RawURLEncoding.EncodeToString(pad32(ecKey.Y.Bytes())),
		}
		_ = json.NewEncoder(w).Encode(jwksDoc{Keys: []jwkKey{rsaJWK, ecJWK}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		code := r.FormValue("code")
		verifier := r.FormValue("code_verifier")
		mu.Lock()
		expectedChallenge := issuedChallenges[code]
		nonce := issuedNonces[code]
		if forcedNonce != "" {
			nonce = forcedNonce
		}
		alg := activeAlg
		kid := activeKid
		aud := forcedAud
		mu.Unlock()

		sum := sha256.Sum256([]byte(verifier))
		gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		if expectedChallenge == "" || gotChallenge != expectedChallenge {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}

		now := time.Now().UTC().Unix()
		idTok := signTestIDToken(t, alg, kid, rsaKey, ecKey, map[string]interface{}{
			"iss":                idpURL,
			"sub":                "oidc-user-42",
			"aud":                aud,
			"nonce":              nonce,
			"iat":                now,
			"exp":                now + 300,
			"email":              "oidc@example.com",
			"preferred_username": "oidcuser",
			"name":               "OIDC User",
		})
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": "idp-access-token",
			"id_token":     idTok,
			"token_type":   "Bearer",
		})
	})

	idp := httptest.NewServer(mux)
	defer idp.Close()
	idpURL = idp.URL

	st, svc := newTestAuthEnv(t, &OIDCConfig{
		Issuer:            idp.URL,
		ClientID:          "httli-client",
		RedirectURL:       "http://localhost:8080/v1/auth/oidc/callback",
		AutoProvision:     true,
		AllowInsecureHTTP: true,
	})

	simulateAuthorize := func(t *testing.T, authURL string) (code, state string) {
		t.Helper()
		u, err := url.Parse(authURL)
		if err != nil {
			t.Fatalf("parse authURL: %v", err)
		}
		q := u.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			t.Fatalf("missing PKCE S256 params in %q", authURL)
		}
		code = "code-" + q.Get("state")
		mu.Lock()
		issuedChallenges[code] = q.Get("code_challenge")
		issuedNonces[code] = q.Get("nonce")
		mu.Unlock()
		return code, q.Get("state")
	}

	// 1. Happy path with RS256 + auto-provisioning
	authURL, state, err := svc.StartOIDCLogin(ctx)
	if err != nil {
		t.Fatalf("StartOIDCLogin: %v", err)
	}
	code, gotState := simulateAuthorize(t, authURL)
	if gotState != state {
		t.Fatalf("state mismatch")
	}
	res, err := svc.CompleteOIDCCallback(ctx, code, state)
	if err != nil {
		t.Fatalf("CompleteOIDCCallback RS256: %v", err)
	}
	if res.User.Username != "oidcuser" || res.User.OIDCSubject != "oidc-user-42" {
		t.Fatalf("unexpected provisioned OIDC user: %+v", res.User)
	}
	// Replay of same state must fail
	if _, err := svc.CompleteOIDCCallback(ctx, code, state); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on OIDC state replay, got %v", err)
	}

	// 2. ES256 login reuses existing provisioned OIDC user
	mu.Lock()
	activeAlg = "ES256"
	activeKid = "ec-1"
	mu.Unlock()
	authURL2, state2, err := svc.StartOIDCLogin(ctx)
	if err != nil {
		t.Fatalf("StartOIDCLogin ES256: %v", err)
	}
	code2, _ := simulateAuthorize(t, authURL2)
	res2, err := svc.CompleteOIDCCallback(ctx, code2, state2)
	if err != nil {
		t.Fatalf("CompleteOIDCCallback ES256: %v", err)
	}
	if res2.User.ID != res.User.ID {
		t.Fatalf("expected same OIDC user ID %q, got %q", res.User.ID, res2.User.ID)
	}

	// Verify session JWT works via AuthenticateBearer
	if id, err := svc.AuthenticateBearer(ctx, "Bearer "+res2.AccessToken); err != nil || id.User.ID != res.User.ID {
		t.Fatalf("OIDC session JWT auth failed: id=%+v err=%v", id, err)
	}
	_ = st

	// 3. Nonce mismatch fails
	mu.Lock()
	forcedNonce = "wrong-nonce"
	mu.Unlock()
	authURL3, state3, _ := svc.StartOIDCLogin(ctx)
	code3, _ := simulateAuthorize(t, authURL3)
	if _, err := svc.CompleteOIDCCallback(ctx, code3, state3); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on nonce mismatch, got %v", err)
	}
	mu.Lock()
	forcedNonce = ""
	forcedAud = "wrong-client"
	mu.Unlock()

	// 4. Audience mismatch fails
	authURL4, state4, _ := svc.StartOIDCLogin(ctx)
	code4, _ := simulateAuthorize(t, authURL4)
	if _, err := svc.CompleteOIDCCallback(ctx, code4, state4); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on aud mismatch, got %v", err)
	}
}

func pad32(b []byte) []byte {
	if len(b) >= 32 {
		return b
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func signTestIDToken(t *testing.T, alg, kid string, rsaKey *rsa.PrivateKey, ecKey *ecdsa.PrivateKey, claims map[string]interface{}) string {
	t.Helper()
	hdrB, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": kid})
	payB, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(payB)
	h := sha256.Sum256([]byte(input))

	var sig []byte
	var err error
	switch alg {
	case "RS256":
		sig, err = rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, h[:])
	case "ES256":
		r, s, signErr := ecdsa.Sign(rand.Reader, ecKey, h[:])
		err = signErr
		if err == nil {
			sig = append(pad32(r.Bytes()), pad32(s.Bytes())...)
		}
	default:
		t.Fatalf("unsupported test alg %q", alg)
	}
	if err != nil {
		t.Fatalf("signTestIDToken: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestFailClosedPATMembershipRevocation(t *testing.T) {
	ctx := context.Background()
	st, svc := newTestAuthEnv(t, nil)

	_ = st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_rev", Slug: "rev", Name: "Rev"})
	_ = st.CreateUser(ctx, domain.User{ID: "usr_rev", Username: "revuser", SystemRole: domain.RoleViewer})

	// Grant membership only in dev initially.
	if err := st.SetEnvMembership(ctx, domain.EnvMembership{
		WorkspaceID: "ws_rev", UserID: "usr_rev", EnvName: "dev", Role: domain.RoleEditor,
	}); err != nil {
		t.Fatalf("SetEnvMembership dev: %v", err)
	}

	// Create an active PAT listing both dev and prod directly in store (simulating stale or broad PAT).
	rawPAT, prefix, hash, err := GeneratePAT()
	if err != nil {
		t.Fatalf("GeneratePAT: %v", err)
	}
	if err := st.CreateToken(ctx, domain.TokenRecord{
		Prefix:      prefix,
		TokenHash:   hash,
		UserID:      "usr_rev",
		WorkspaceID: "ws_rev",
		Name:        "pat",
		EnvRoles:    map[string]string{"dev": domain.RoleEditor, "prod": domain.RoleRunner, "*": domain.RoleEditor},
	}); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	patID, err := svc.AuthenticateBearer(ctx, "Bearer "+rawPAT)
	if err != nil {
		t.Fatalf("AuthenticateBearer PAT: %v", err)
	}

	// Dev has active membership -> succeeds.
	if actor, err := svc.AuthorizeEnv(ctx, patID, "ws_rev", "dev", PermSecretWrite); err != nil || actor.Role != domain.RoleEditor {
		t.Fatalf("expected active PAT to succeed in dev, got actor=%+v err=%v", actor, err)
	}

	// Prod has NO membership in store -> MUST fail closed (ErrForbidden) even though PAT claims prod/wildcard.
	if _, err := svc.AuthorizeEnv(ctx, patID, "ws_rev", "prod", PermRun); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for absent membership in prod, got %v", err)
	}

	// Remove user's dev membership -> existing active PAT MUST now fail closed with ErrForbidden!
	if err := st.DeleteEnvMembership(ctx, "ws_rev", "usr_rev", "dev"); err != nil {
		t.Fatalf("DeleteEnvMembership: %v", err)
	}
	if _, err := svc.AuthorizeEnv(ctx, patID, "ws_rev", "dev", PermCollectionRead); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden after membership revocation, got %v", err)
	}
}

func TestOIDCStateCapacityAndEviction(t *testing.T) {
	ctx := context.Background()
	var idpURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":                 idpURL,
			"authorization_endpoint": idpURL + "/authorize",
			"token_endpoint":         idpURL + "/token",
			"jwks_uri":               idpURL + "/jwks.json",
		})
	})
	idp := httptest.NewServer(mux)
	defer idp.Close()
	idpURL = idp.URL

	_, svc := newTestAuthEnv(t, &OIDCConfig{
		Issuer:                 idp.URL,
		ClientID:               "httli-cap",
		RedirectURL:            "http://localhost/cb",
		MaxOIDCStates:          24,
		MaxOIDCStatesPerClient: 4,
		AllowInsecureHTTP:      true,
	})

	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }

	// 1. Single abusive client hits per-client cap while other clients remain unaffected.
	for i := 0; i < 4; i++ {
		if _, _, err := svc.StartOIDCLoginForClient(ctx, "198.51.100.1"); err != nil {
			t.Fatalf("attacker StartOIDCLoginForClient %d: %v", i, err)
		}
	}
	if _, _, err := svc.StartOIDCLoginForClient(ctx, "198.51.100.1"); !errors.Is(err, ErrOIDCStateCapacity) || !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrOIDCStateCapacity for attacker client, got %v", err)
	}
	if _, state, err := svc.StartOIDCLoginForClient(ctx, "203.0.113.5"); err != nil || state == "" {
		t.Fatalf("legitimate client should not be blocked by attacker client cap, got state=%q err=%v", state, err)
	}

	// 2. Distributed flood across distinct clients fills global capacity; oldest pending state is evicted
	// rather than globally locking out legitimate users for 10m.
	var firstEvictable string
	for i := 0; i < 30; i++ {
		_, stVal, err := svc.StartOIDCLoginForClient(ctx, "bot-"+string(rune('A'+i/26))+string(rune('a'+i%26)))
		if err != nil {
			t.Fatalf("distributed StartOIDCLoginForClient %d failed: %v", i, err)
		}
		if i == 0 {
			firstEvictable = stVal
		}
	}

	svc.oidcMu.Lock()
	count := len(svc.oidcStates)
	_, firstStillPresent := svc.oidcStates[firstEvictable]
	svc.oidcMu.Unlock()
	if count > 24 {
		t.Fatalf("oidcStates exceeded maxOIDCStates=24: got %d", count)
	}
	if firstStillPresent {
		t.Fatal("expected oldest pending state to be evicted under global capacity pressure")
	}

	// 3. Advance clock past TTL; expired entries are evicted cleanly (including attacker's).
	now = now.Add(defaultOIDCStateTTL + time.Second)
	if _, state, err := svc.StartOIDCLoginForClient(ctx, "198.51.100.1"); err != nil || state == "" {
		t.Fatalf("expected StartOIDCLoginForClient to succeed after expired eviction, got state=%q err=%v", state, err)
	}
}

func TestArgon2idConcurrencyCap(t *testing.T) {
	ctx := context.Background()
	st, _ := newTestAuthEnv(t, nil)
	signingKey := make([]byte, 32)
	for i := range signingKey {
		signingKey[i] = byte(i + 1)
	}

	// Use heavy Argon2id params and a 1-slot semaphore with short 20ms wait timeout so
	// concurrent verification deterministically exceeds capacity.
	svc, err := NewService(Config{
		Store:                st,
		SigningKey:           signingKey,
		MaxConcurrentAuthOps: 1,
		AuthQueueTimeout:     20 * time.Millisecond,
		Argon2: &Argon2Params{
			Memory:      64 * 1024,
			Iterations:  6,
			Parallelism: 1,
			SaltLength:  16,
			KeyLength:   32,
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	hash, err := svc.HashPassword("StrongPassword!1")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := st.CreateUser(ctx, domain.User{
		ID: "usr_conc", Username: "conc", PasswordHash: hash, SystemRole: domain.RoleViewer,
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Hold the single auth slot manually to test deterministic queue timeout & ctx cancellation.
	release, err := svc.acquireAuthSlot(ctx)
	if err != nil {
		t.Fatalf("acquireAuthSlot: %v", err)
	}

	if _, err := svc.LoginPassword(ctx, "conc", "StrongPassword!1"); !errors.Is(err, ErrAuthCapacity) {
		release()
		t.Fatalf("expected ErrAuthCapacity when semaphore saturated, got %v", err)
	}
	release()

	// Context timeout/cancellation while waiting on saturated semaphore must also return ErrAuthCapacity.
	svcLongWait, err := NewService(Config{
		Store:                st,
		SigningKey:           signingKey,
		MaxConcurrentAuthOps: 1,
		AuthQueueTimeout:     5 * time.Second,
		Argon2: &Argon2Params{
			Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32,
		},
	})
	if err != nil {
		t.Fatalf("NewService long wait: %v", err)
	}
	release2, err := svcLongWait.acquireAuthSlot(ctx)
	if err != nil {
		t.Fatalf("acquireAuthSlot 2: %v", err)
	}
	waitCtx, waitCancel := context.WithTimeout(ctx, 15*time.Millisecond)
	defer waitCancel()
	if _, err := svcLongWait.LoginPassword(waitCtx, "conc", "StrongPassword!1"); !errors.Is(err, ErrAuthCapacity) || !errors.Is(err, context.DeadlineExceeded) {
		release2()
		t.Fatalf("expected ErrAuthCapacity wrapping DeadlineExceeded on queued ctx timeout, got %v", err)
	}
	release2()

	// Once slot is released, login succeeds cleanly.
	if res, err := svc.LoginPassword(ctx, "conc", "StrongPassword!1"); err != nil || res.AccessToken == "" {
		t.Fatalf("expected LoginPassword to succeed after slot release, got res=%+v err=%v", res, err)
	}
}

func TestHasWorkspacePermissionAndGlobalSystemAdmin(t *testing.T) {
	ctx := context.Background()
	st, svc := newTestAuthEnv(t, nil)

	_ = st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_1", Slug: "ws1", Name: "WS1"})
	_ = st.CreateWorkspace(ctx, domain.Workspace{ID: "ws_2", Slug: "ws2", Name: "WS2"})

	_ = st.CreateUser(ctx, domain.User{ID: "usr_owner", Username: "gowner", SystemRole: domain.RoleOwner})
	_ = st.CreateUser(ctx, domain.User{ID: "usr_admin", Username: "gadmin", SystemRole: domain.RoleAdmin})
	_ = st.CreateUser(ctx, domain.User{ID: "usr_editor", Username: "geditor", SystemRole: domain.RoleEditor})
	_ = st.CreateUser(ctx, domain.User{ID: "usr_dev_viewer", Username: "dviewer", SystemRole: domain.RoleViewer})

	// RequireGlobalSystemAdmin checks
	for _, tc := range []struct {
		uid     string
		wantErr error
	}{
		{"usr_owner", nil},
		{"usr_admin", nil},
		{"usr_editor", domain.ErrForbidden},
		{"usr_dev_viewer", domain.ErrForbidden},
	} {
		tok, _, _ := svc.IssueSessionToken(domain.User{ID: tc.uid, Username: tc.uid})
		id, err := svc.AuthenticateBearer(ctx, "Bearer "+tok)
		if err != nil {
			t.Fatalf("AuthenticateBearer %s: %v", tc.uid, err)
		}
		err = RequireGlobalSystemAdmin(id)
		if !errors.Is(err, tc.wantErr) {
			t.Fatalf("RequireGlobalSystemAdmin(%s): got %v, want %v", tc.uid, err, tc.wantErr)
		}
	}

	// PAT for global owner MUST still fail RequireGlobalSystemAdmin
	_ = st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_owner", EnvName: "*", Role: domain.RoleOwner})
	ownerJWT, _, _ := svc.IssueSessionToken(domain.User{ID: "usr_owner", Username: "gowner"})
	ownerID, _ := svc.AuthenticateBearer(ctx, "Bearer "+ownerJWT)
	ownerPATRaw, _, err := svc.CreatePAT(ctx, ownerID, CreatePATRequest{
		WorkspaceID: "ws_1", Name: "p", EnvRoles: map[string]string{"*": domain.RoleOwner},
	})
	if err != nil {
		t.Fatalf("CreatePAT owner: %v", err)
	}
	ownerPATID, _ := svc.AuthenticateBearer(ctx, "Bearer "+ownerPATRaw)
	if err := RequireGlobalSystemAdmin(ownerPATID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected PAT to fail RequireGlobalSystemAdmin with ErrForbidden, got %v", err)
	}

	// Concrete env viewer can read workspace collections metadata (HasWorkspacePermission), not run/write.
	_ = st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_dev_viewer", EnvName: "dev", Role: domain.RoleViewer})
	dvJWT, _, _ := svc.IssueSessionToken(domain.User{ID: "usr_dev_viewer", Username: "dviewer"})
	dvID, _ := svc.AuthenticateBearer(ctx, "Bearer "+dvJWT)
	if actor, err := svc.HasWorkspacePermission(ctx, dvID, "ws_1", PermCollectionRead); err != nil || actor.Role != domain.RoleViewer {
		t.Fatalf("dev viewer HasWorkspacePermission(PermCollectionRead) failed: actor=%+v err=%v", actor, err)
	}
	if _, err := svc.HasWorkspacePermission(ctx, dvID, "ws_1", PermRun); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for dev viewer PermRun, got %v", err)
	}
	if _, err := svc.HasWorkspacePermission(ctx, dvID, "ws_2", PermCollectionRead); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for non-member workspace ws_2, got %v", err)
	}

	// Wildcard membership + concrete PAT intersection
	_ = st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_1", UserID: "usr_editor", EnvName: "*", Role: domain.RoleEditor})
	edJWT, _, _ := svc.IssueSessionToken(domain.User{ID: "usr_editor", Username: "geditor"})
	edID, _ := svc.AuthenticateBearer(ctx, "Bearer "+edJWT)
	patRaw, _, err := svc.CreatePAT(ctx, edID, CreatePATRequest{
		WorkspaceID: "ws_1", Name: "dev-runner", EnvRoles: map[string]string{"dev": domain.RoleRunner},
	})
	if err != nil {
		t.Fatalf("CreatePAT dev-runner: %v", err)
	}
	patID, _ := svc.AuthenticateBearer(ctx, "Bearer "+patRaw)
	if actor, err := svc.HasWorkspacePermission(ctx, patID, "ws_1", PermCollectionRead); err != nil || actor.Role != domain.RoleRunner {
		t.Fatalf("PAT wildcard-member+dev-pat HasWorkspacePermission failed: actor=%+v err=%v", actor, err)
	}
	if _, err := svc.HasWorkspacePermission(ctx, patID, "ws_1", PermCollectionWrite); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for runner PAT on PermCollectionWrite, got %v", err)
	}
	if _, err := svc.HasWorkspacePermission(ctx, patID, "ws_2", PermCollectionRead); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for cross-workspace PAT, got %v", err)
	}

	// Disjoint PAT env (user has dev only, PAT injected directly for prod only) fails closed.
	_ = st.SetEnvMembership(ctx, domain.EnvMembership{WorkspaceID: "ws_2", UserID: "usr_dev_viewer", EnvName: "dev", Role: domain.RoleEditor})
	disjointRaw, prefix, hash, _ := GeneratePAT()
	_ = st.CreateToken(ctx, domain.TokenRecord{
		Prefix: prefix, TokenHash: hash, UserID: "usr_dev_viewer", WorkspaceID: "ws_2",
		Name: "disjoint", EnvRoles: map[string]string{"prod": domain.RoleRunner},
	})
	disjointID, _ := svc.AuthenticateBearer(ctx, "Bearer "+disjointRaw)
	if _, err := svc.HasWorkspacePermission(ctx, disjointID, "ws_2", PermCollectionRead); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for disjoint PAT lacking matching env membership, got %v", err)
	}
}
