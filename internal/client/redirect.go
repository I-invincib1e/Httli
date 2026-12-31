package client

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/I-invincib1e/httli/internal/config"
	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/redact"
)

// RedirectPolicy configures hardened HTTP redirect behavior across CLI, batch, diff, and server executions.
type RedirectPolicy struct {
	FollowRedirects       bool
	MaxRedirects          int
	AllowedHosts          string
	AllowedHostLists      []string
	Role                  string
	Policy                *domain.SecurityPolicy
	Scrubber              domain.SecretScrubber
	SecretValues          []string
	OnCrossOriginRedirect func(from, to *url.URL)
}

// NewCheckRedirect returns a hardened http.Client.CheckRedirect callback enforcing scheme validation,
// host allowlists, runner cross-origin blocks, 307/308 cross-origin body blocks, and credential/query secret stripping.
func NewCheckRedirect(opts RedirectPolicy) func(req *http.Request, via []*http.Request) error {
	if !opts.FollowRedirects {
		return func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	maxRedir := opts.MaxRedirects
	if maxRedir <= 0 {
		maxRedir = 10
	}

	allowedHostLists := collectAllowedHostLists(opts)

	role := strings.ToLower(strings.TrimSpace(opts.Role))
	if role == "" && opts.Policy != nil {
		role = strings.ToLower(strings.TrimSpace(opts.Policy.Role))
	}

	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedir {
			return fmt.Errorf("stopped after %d redirects", maxRedir)
		}
		if req == nil || req.URL == nil {
			return &domain.PolicyError{
				Code: "redirect_invalid_target",
				Err:  fmt.Errorf("blocked redirect with nil target URL"),
			}
		}

		scheme := strings.ToLower(strings.TrimSpace(req.URL.Scheme))
		if scheme != "http" && scheme != "https" {
			return &domain.PolicyError{
				Code: "redirect_scheme_blocked",
				Err:  fmt.Errorf("blocked redirect to unsupported scheme %q (only http and https are allowed)", req.URL.Scheme),
			}
		}
		if strings.TrimSpace(req.URL.Host) == "" {
			return &domain.PolicyError{
				Code: "redirect_invalid_target",
				Err:  fmt.Errorf("blocked redirect to URL with empty host"),
			}
		}

		for _, allowlist := range allowedHostLists {
			if err := config.CheckHostAllowed(req.URL.Host, allowlist); err != nil {
				return &domain.PolicyError{
					Code: "host_not_allowed",
					Err:  err,
				}
			}
		}

		stripCreds := shouldStripRedirectCredentials(via, req)
		if stripCreds && opts.OnCrossOriginRedirect != nil && len(via) > 0 {
			opts.OnCrossOriginRedirect(via[0].URL, req.URL)
		}

		if stripCreds && (role == domain.RoleRunner || role == domain.RoleViewer) {
			return &domain.PolicyError{
				Code: "redirect_cross_origin_blocked",
				Err:  fmt.Errorf("blocked cross-origin redirect to %s for role %s", FormatOrigin(req.URL), role),
			}
		}

		if stripCreds {
			method := strings.ToUpper(strings.TrimSpace(req.Method))
			isBodyMethod := method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
			hasPayload := req.Body != nil || req.ContentLength > 0
			is307or308 := req.Response != nil && (req.Response.StatusCode == http.StatusTemporaryRedirect || req.Response.StatusCode == http.StatusPermanentRedirect)

			if (is307or308 && (isBodyMethod || hasPayload)) || (req.Response == nil && (isBodyMethod || hasPayload)) {
				return &domain.PolicyError{
					Code: "redirect_body_blocked",
					Err:  fmt.Errorf("blocked cross-origin %s body forwarding across redirect to %s", method, FormatOrigin(req.URL)),
				}
			}

			if urlPathContainsSecret(req.URL, opts.SecretValues, opts.Scrubber) {
				return &domain.PolicyError{
					Code: "redirect_secret_path_blocked",
					Err:  fmt.Errorf("blocked cross-origin redirect containing credential material in URL path to %s", FormatOrigin(req.URL)),
				}
			}

			stripRedirectCredentials(req, opts.SecretValues, opts.Scrubber)
		}

		return nil
	}
}

func collectAllowedHostLists(opts RedirectPolicy) []string {
	var lists []string
	seen := make(map[string]struct{})
	add := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		if _, ok := seen[trimmed]; ok {
			return
		}
		seen[trimmed] = struct{}{}
		lists = append(lists, trimmed)
	}
	for _, list := range opts.AllowedHostLists {
		add(list)
	}
	add(opts.AllowedHosts)
	if opts.Policy != nil {
		add(opts.Policy.AllowedHosts)
	}
	return lists
}

func urlPathContainsSecret(u *url.URL, secretValues []string, scrubber domain.SecretScrubber) bool {
	if u == nil {
		return false
	}
	if valueContainsSecret(u.Path, secretValues, scrubber) {
		return true
	}
	if u.RawPath != "" && valueContainsSecret(u.RawPath, secretValues, scrubber) {
		return true
	}
	if ep := u.EscapedPath(); ep != "" && ep != u.Path && ep != u.RawPath && valueContainsSecret(ep, secretValues, scrubber) {
		return true
	}
	return false
}

func buildCheckRedirect(cfg *config.Config, allowedHosts string) func(req *http.Request, via []*http.Request) error {
	var secrets []string
	if cfg != nil {
		if cfg.BearerToken != "" {
			secrets = append(secrets, cfg.BearerToken)
		}
		if cfg.BasicAuth != "" {
			secrets = append(secrets, cfg.BasicAuth)
		}
	}
	return NewCheckRedirect(RedirectPolicy{
		FollowRedirects: cfg != nil && cfg.FollowRedirects,
		MaxRedirects:    10,
		AllowedHosts:    allowedHosts,
		SecretValues:    secrets,
	})
}

func stripRedirectCredentials(req *http.Request, secretValues []string, scrubber domain.SecretScrubber) {
	for k, vals := range req.Header {
		if redact.IsSensitiveHeader(k) {
			delete(req.Header, k)
			continue
		}
		for _, v := range vals {
			if valueContainsSecret(v, secretValues, scrubber) {
				delete(req.Header, k)
				break
			}
		}
	}

	if req.URL != nil {
		req.URL.User = nil
		stripSensitiveQueryParams(req.URL, secretValues, scrubber)
	}
}

func stripSensitiveQueryParams(u *url.URL, secretValues []string, scrubber domain.SecretScrubber) {
	if u == nil || u.RawQuery == "" {
		return
	}
	pairs := strings.Split(u.RawQuery, "&")
	kept := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		if pair == "" {
			continue
		}
		kv := strings.SplitN(pair, "=", 2)
		key := kv[0]
		if dec, err := url.QueryUnescape(key); err == nil {
			key = dec
		}
		if redact.IsSensitiveParam(key) {
			continue
		}
		if len(kv) == 2 {
			val := kv[1]
			if dec, err := url.QueryUnescape(val); err == nil {
				val = dec
			}
			if valueContainsSecret(val, secretValues, scrubber) {
				continue
			}
		}
		kept = append(kept, pair)
	}
	u.RawQuery = strings.Join(kept, "&")
}

func valueContainsSecret(val string, secretValues []string, scrubber domain.SecretScrubber) bool {
	if val == "" {
		return false
	}
	for _, sec := range secretValues {
		if sec != "" && strings.Contains(val, sec) {
			return true
		}
	}
	if scrubber != nil && scrubber.ScrubString(val) != val {
		return true
	}
	return false
}

// IsSameOrigin reports whether two URLs share an exact canonical (scheme, host, port) origin.
func IsSameOrigin(a, b *url.URL) bool {
	return isSameOrigin(a, b)
}

// FormatOrigin returns the canonical origin string for u (e.g. "https://api.example.com" or "http://127.0.0.1:8080").
func FormatOrigin(u *url.URL) string {
	scheme, host, port := canonicalOrigin(u)
	if scheme == "" || host == "" {
		return ""
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") || port == "" {
		if strings.Contains(host, ":") {
			return fmt.Sprintf("%s://[%s]", scheme, host)
		}
		return fmt.Sprintf("%s://%s", scheme, host)
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port))
}

func canonicalOrigin(u *url.URL) (scheme, host, port string) {
	if u == nil {
		return "", "", ""
	}
	scheme = strings.ToLower(strings.TrimSpace(u.Scheme))
	host = strings.ToLower(strings.TrimSpace(u.Hostname()))
	port = u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return scheme, host, port
}

func isSameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	sa, ha, pa := canonicalOrigin(a)
	sb, hb, pb := canonicalOrigin(b)
	return sa != "" && ha != "" && sa == sb && ha == hb && pa == pb
}

func isSchemeDowngrade(prev, next *url.URL) bool {
	if prev == nil || next == nil {
		return true
	}
	return strings.EqualFold(prev.Scheme, "https") && strings.EqualFold(next.Scheme, "http")
}

func shouldStripRedirectCredentials(via []*http.Request, next *http.Request) bool {
	if len(via) == 0 || next == nil || next.URL == nil {
		return true
	}
	origin := via[0].URL
	if !isSameOrigin(origin, next.URL) {
		return true
	}
	prev := origin
	for _, hop := range via[1:] {
		if hop == nil || hop.URL == nil {
			return true
		}
		if !isSameOrigin(origin, hop.URL) || isSchemeDowngrade(prev, hop.URL) {
			return true
		}
		prev = hop.URL
	}
	return isSchemeDowngrade(prev, next.URL)
}
