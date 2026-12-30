package conn

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/I-invincib1e/httli/internal/domain"
)

const (
	defaultRefreshTimeout = 30 * time.Second
	maxRefreshAttempts    = 1
)

// RefreshKey isolates singleflight 401 token refreshes per workspace, environment, user, and connection.
type RefreshKey struct {
	WorkspaceID    string
	EnvName        string
	UserID         string
	ConnectionName string
}

// String returns a collision-free canonical key for singleflight deduplication.
func (k RefreshKey) String() string {
	return fmt.Sprintf("%q|%q|%q|%q", k.WorkspaceID, k.EnvName, k.UserID, k.ConnectionName)
}

func refreshKeyFromSession(sk domain.SessionKey) RefreshKey {
	return RefreshKey{
		WorkspaceID:    sk.WorkspaceID,
		EnvName:        sk.EnvName,
		UserID:         sk.UserID,
		ConnectionName: sk.ConnectionName,
	}
}

// TokenRefresher obtains a fresh SessionRecord (access/refresh tokens) for a connection.
type TokenRefresher func(ctx context.Context, key domain.SessionKey, profile domain.ConnectionProfile) (*domain.SessionRecord, error)

// SessionBackend optionally persists refreshed session tokens across requests.
type SessionBackend interface {
	GetSession(ctx context.Context, key domain.SessionKey) (*domain.SessionRecord, error)
	PutSession(ctx context.Context, rec domain.SessionRecord) error
}

// RefreshCoordinatorOptions configures a RefreshCoordinator.
type RefreshCoordinatorOptions struct {
	HTTPClient     *http.Client
	Backend        SessionBackend
	SecretLookup   func(ref string) (string, bool)
	RefreshTimeout time.Duration
	Now            func() time.Time
}

// RefreshCoordinator deduplicates concurrent 401 token refreshes via singleflight,
// caps retry attempts at 1, and blocks refreshes after cross-origin redirects.
type RefreshCoordinator struct {
	sf             singleflight.Group
	mu             sync.RWMutex
	sessions       map[string]domain.SessionRecord
	httpClient     *http.Client
	backend        SessionBackend
	secretLookup   func(ref string) (string, bool)
	refreshTimeout time.Duration
	now            func() time.Time
}

// NewRefreshCoordinator constructs a RefreshCoordinator.
func NewRefreshCoordinator(opts RefreshCoordinatorOptions) *RefreshCoordinator {
	timeout := opts.RefreshTimeout
	if timeout <= 0 {
		timeout = defaultRefreshTimeout
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &RefreshCoordinator{
		sessions:       make(map[string]domain.SessionRecord),
		httpClient:     hc,
		backend:        opts.Backend,
		secretLookup:   opts.SecretLookup,
		refreshTimeout: timeout,
		now:            nowFn,
	}
}

// GetCachedToken returns a valid non-expired cached session for key if available.
func (c *RefreshCoordinator) GetCachedToken(ctx context.Context, key domain.SessionKey) (*domain.SessionRecord, bool) {
	sfKey := refreshKeyFromSession(key).String()
	now := c.now()

	c.mu.RLock()
	rec, ok := c.sessions[sfKey]
	c.mu.RUnlock()
	if ok && rec.AccessToken != "" && (rec.ExpiresAt.IsZero() || now.Before(rec.ExpiresAt)) {
		cp := cloneSessionRecord(rec)
		return &cp, true
	}

	if c.backend != nil {
		if persisted, err := c.backend.GetSession(ctx, key); err == nil && persisted != nil && persisted.AccessToken != "" {
			if persisted.ExpiresAt.IsZero() || now.Before(persisted.ExpiresAt) {
				cp := cloneSessionRecord(*persisted)
				c.mu.Lock()
				c.sessions[sfKey] = cp
				c.mu.Unlock()
				ret := cloneSessionRecord(cp)
				return &ret, true
			}
		}
	}

	return nil, false
}

// SetCachedSession stores rec in the in-memory session cache.
func (c *RefreshCoordinator) SetCachedSession(rec domain.SessionRecord) {
	sfKey := refreshKeyFromSession(rec.Key).String()
	c.mu.Lock()
	c.sessions[sfKey] = cloneSessionRecord(rec)
	c.mu.Unlock()
}

// ClearCachedSession removes any cached session for key.
func (c *RefreshCoordinator) ClearCachedSession(key domain.SessionKey) {
	sfKey := refreshKeyFromSession(key).String()
	c.mu.Lock()
	delete(c.sessions, sfKey)
	c.mu.Unlock()
}

// Refresh deduplicates token refresh for (workspace_id, env, user_id, conn_name) using singleflight.
// If another goroutine has already refreshed failedToken into a distinct valid token, that token is returned
// without performing a duplicate refresh call.
func (c *RefreshCoordinator) Refresh(
	ctx context.Context,
	key domain.SessionKey,
	profile domain.ConnectionProfile,
	failedToken string,
	refresher TokenRefresher,
) (*domain.SessionRecord, bool, error) {
	if profile.Auth == nil || !profile.Auth.RefreshOn401 {
		return nil, false, &domain.PolicyError{
			Code: "refresh_disabled",
			Err:  fmt.Errorf("connection %q does not allow refresh_on_401", profile.Name),
		}
	}

	if cached, ok := c.freshReplacement(key, failedToken); ok {
		return cached, true, nil
	}

	sfKey := refreshKeyFromSession(key).String()
	ch := c.sf.DoChan(sfKey, func() (interface{}, error) {
		if cached, ok := c.freshReplacement(key, failedToken); ok {
			return *cached, nil
		}

		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.refreshTimeout)
		defer cancel()

		var (
			rec *domain.SessionRecord
			err error
		)
		if refresher != nil {
			rec, err = refresher(refreshCtx, key, profile)
		} else if strings.EqualFold(strings.TrimSpace(profile.Auth.Type), "oauth2_cc") {
			rec, err = c.refreshOAuth2ClientCredentials(refreshCtx, key, profile)
		} else {
			return nil, fmt.Errorf("no token refresher configured for auth type %q on connection %q", profile.Auth.Type, profile.Name)
		}
		if err != nil {
			return nil, err
		}
		if rec == nil || strings.TrimSpace(rec.AccessToken) == "" {
			return nil, fmt.Errorf("token refresh for connection %q returned empty access token", profile.Name)
		}

		stored := cloneSessionRecord(*rec)
		stored.Key = key
		if stored.UpdatedAt.IsZero() {
			stored.UpdatedAt = c.now()
		}

		c.mu.Lock()
		c.sessions[sfKey] = stored
		c.mu.Unlock()

		if c.backend != nil {
			if err := c.backend.PutSession(refreshCtx, stored); err != nil {
				return nil, fmt.Errorf("persist refreshed session for connection %q: %w", profile.Name, err)
			}
		}

		return stored, nil
	})

	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Shared, res.Err
		}
		rec, ok := res.Val.(domain.SessionRecord)
		if !ok {
			return nil, res.Shared, fmt.Errorf("unexpected refresh result type %T", res.Val)
		}
		cp := cloneSessionRecord(rec)
		return &cp, res.Shared, nil
	}
}

func (c *RefreshCoordinator) freshReplacement(key domain.SessionKey, failedToken string) (*domain.SessionRecord, bool) {
	sfKey := refreshKeyFromSession(key).String()
	now := c.now()

	c.mu.RLock()
	rec, ok := c.sessions[sfKey]
	c.mu.RUnlock()
	if !ok || rec.AccessToken == "" {
		return nil, false
	}
	if rec.AccessToken == failedToken {
		return nil, false
	}
	if !rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt) {
		return nil, false
	}
	cp := cloneSessionRecord(rec)
	return &cp, true
}

// RefreshAttemptFunc executes a single request attempt with accessToken and returns the response
// plus whether a cross-origin redirect occurred during the attempt.
type RefreshAttemptFunc func(ctx context.Context, accessToken string) (resp *http.Response, crossedOrigin bool, err error)

// RefreshExecuteInput configures ExecuteWithRefresh.
type RefreshExecuteInput struct {
	SessionKey   domain.SessionKey
	Profile      domain.ConnectionProfile
	InitialURL   string
	InitialToken string
	Refresher    TokenRefresher
	Attempt      RefreshAttemptFunc
}

// ExecuteWithRefresh runs Attempt and, upon receiving 401 Unauthorized, refreshes the token once via
// singleflight and retries at most once. It never refreshes after a cross-origin redirect.
func (c *RefreshCoordinator) ExecuteWithRefresh(ctx context.Context, input RefreshExecuteInput) (*http.Response, error) {
	if input.Attempt == nil {
		return nil, fmt.Errorf("attempt callback is required")
	}

	token := input.InitialToken
	if cached, ok := c.GetCachedToken(ctx, input.SessionKey); ok {
		token = cached.AccessToken
	}

	resp, crossedOrigin, err := input.Attempt(ctx, token)
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}

	if input.Profile.Auth == nil || !input.Profile.Auth.RefreshOn401 {
		return resp, nil
	}
	if isCrossOriginResponse(input.InitialURL, resp, crossedOrigin) {
		return resp, nil
	}

	// Drain and close initial 401 body so connection pools can reuse the underlying socket.
	if resp.Body != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	// Strictly capped at maxRefreshAttempts (1) refresh + retry cycle.
	for attempt := 0; attempt < maxRefreshAttempts; attempt++ {
		rec, _, refreshErr := c.Refresh(ctx, input.SessionKey, input.Profile, token, input.Refresher)
		if refreshErr != nil {
			return nil, refreshErr
		}
		retryResp, _, retryErr := input.Attempt(ctx, rec.AccessToken)
		return retryResp, retryErr
	}

	return resp, nil
}

// DoWithRefresh executes an HTTP request constructed by reqBuilder using httpClient,
// automatically wrapping CheckRedirect to track cross-origin hops (including multi-hop bounces)
// and performing at most one singleflight-deduplicated 401 refresh + retry.
func (c *RefreshCoordinator) DoWithRefresh(
	ctx context.Context,
	httpClient *http.Client,
	key domain.SessionKey,
	profile domain.ConnectionProfile,
	initialToken string,
	reqBuilder func(ctx context.Context, accessToken string) (*http.Request, error),
	refresher TokenRefresher,
) (*http.Response, error) {
	if httpClient == nil {
		httpClient = c.httpClient
	}
	if reqBuilder == nil {
		return nil, fmt.Errorf("reqBuilder is required")
	}

	return c.ExecuteWithRefresh(ctx, RefreshExecuteInput{
		SessionKey:   key,
		Profile:      profile,
		InitialURL:   key.Origin,
		InitialToken: initialToken,
		Refresher:    refresher,
		Attempt: func(ctx context.Context, accessToken string) (*http.Response, bool, error) {
			req, err := reqBuilder(ctx, accessToken)
			if err != nil {
				return nil, false, err
			}
			var crossed atomic.Bool
			clientCopy := *httpClient
			origCheckRedirect := httpClient.CheckRedirect
			clientCopy.CheckRedirect = func(nextReq *http.Request, via []*http.Request) error {
				if len(via) > 0 && via[0] != nil && via[0].URL != nil && nextReq != nil && nextReq.URL != nil {
					if !SameOrigin(via[0].URL.String(), nextReq.URL.String()) {
						crossed.Store(true)
					}
				}
				if origCheckRedirect != nil {
					return origCheckRedirect(nextReq, via)
				}
				if len(via) >= 10 {
					return fmt.Errorf("stopped after 10 redirects")
				}
				return nil
			}

			var origReqURL string
			if req.URL != nil {
				origReqURL = req.URL.String()
			}
			resp, err := clientCopy.Do(req)
			if err != nil {
				return nil, crossed.Load(), err
			}
			return resp, crossed.Load() || isCrossOriginResponse(origReqURL, resp, false), nil
		},
	})
}

func isCrossOriginResponse(initialURL string, resp *http.Response, crossedFlag bool) bool {
	if crossedFlag {
		return true
	}
	if resp == nil || resp.Request == nil || resp.Request.URL == nil || strings.TrimSpace(initialURL) == "" {
		return false
	}
	return !SameOrigin(initialURL, resp.Request.URL.String())
}

func (c *RefreshCoordinator) refreshOAuth2ClientCredentials(
	ctx context.Context,
	key domain.SessionKey,
	profile domain.ConnectionProfile,
) (*domain.SessionRecord, error) {
	auth := profile.Auth
	if auth == nil {
		return nil, fmt.Errorf("connection %q has no auth configuration", profile.Name)
	}
	tokenURL := strings.TrimSpace(auth.TokenURL)
	if tokenURL == "" {
		return nil, fmt.Errorf("connection %q oauth2_cc auth requires token_url", profile.Name)
	}
	u, err := parseStrictOriginURL(tokenURL)
	if err != nil {
		return nil, fmt.Errorf("connection %q invalid token_url %q: %w", profile.Name, tokenURL, err)
	}
	if strings.EqualFold(u.Scheme, "http") && !auth.AllowHTTPAuth && !(profile.AllowLocalDev && isLoopbackHost(u.Hostname())) {
		return nil, &domain.PolicyError{
			Code: "http_auth_blocked",
			Err:  fmt.Errorf("connection %q refuses OAuth2 client_credentials exchange over plaintext HTTP (%s)", profile.Name, u.Host),
		}
	}

	lookup := c.secretLookup
	if lookup == nil {
		lookup = func(string) (string, bool) { return "", false }
	}
	clientID, ok := lookup(auth.ClientIDRef)
	if !ok || clientID == "" {
		return nil, fmt.Errorf("client_id_ref %q not found for connection %q", auth.ClientIDRef, profile.Name)
	}
	clientSecret, ok := lookup(auth.ClientSecretRef)
	if !ok || clientSecret == "" {
		return nil, fmt.Errorf("client_secret_ref %q not found for connection %q", auth.ClientSecretRef, profile.Name)
	}

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	if len(auth.Scopes) > 0 {
		form.Set("scope", strings.Join(auth.Scopes, " "))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
	}

	var tokenResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("invalid OAuth2 token response JSON: %w", err)
	}
	if strings.TrimSpace(tokenResp.AccessToken) == "" {
		return nil, fmt.Errorf("OAuth2 token response missing access_token")
	}

	var expiresAt time.Time
	if tokenResp.ExpiresIn > 0 {
		expiresAt = c.now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	}

	return &domain.SessionRecord{
		Key:          key,
		AccessToken:  tokenResp.AccessToken,
		RefreshToken: tokenResp.RefreshToken,
		ExpiresAt:    expiresAt,
		UpdatedAt:    c.now(),
	}, nil
}

func cloneSessionRecord(rec domain.SessionRecord) domain.SessionRecord {
	cp := rec
	if len(rec.CapturedVars) > 0 {
		cp.CapturedVars = make(map[string]string, len(rec.CapturedVars))
		for k, v := range rec.CapturedVars {
			cp.CapturedVars[k] = v
		}
	}
	return cp
}
