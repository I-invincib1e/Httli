package client

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/netguard"
)

// Unchecked marks a SafeClientBuilder before dial-time SSRF guards are configured.
type Unchecked struct{}

// DialGuarded marks a SafeClientBuilder with a dial-time SSRF guard awaiting redirect policy.
type DialGuarded struct{}

// VerifiedClient marks a SafeClientBuilder ready to construct an *http.Client.
type VerifiedClient struct{}

// SafeClientBuilder constructs outbound HTTP clients via compile-time typestate transitions:
// NewSafeClientBuilder() -> WithDialGuard(policy) -> WithRedirectPolicy(fn) -> Build().
type SafeClientBuilder[S any] struct {
	policy            domain.SecurityPolicy
	resolveOverrides  map[string]string
	timeout           time.Duration
	tlsConfig         *tls.Config
	proxyURL          *url.URL
	checkRedirect     func(req *http.Request, via []*http.Request) error
	hasDialGuard      bool
	hasRedirectPolicy bool
}

// NewSafeClientBuilder returns a builder in the Unchecked typestate with safe defaults
// (strict SSRF mode, 30s timeout, TLS 1.2 minimum).
func NewSafeClientBuilder() *SafeClientBuilder[Unchecked] {
	return &SafeClientBuilder[Unchecked]{
		policy: domain.SecurityPolicy{
			Mode:     domain.ModeServer,
			SSRFMode: domain.SSRFModeStrict,
		},
		timeout: 30 * time.Second,
	}
}

// WithTimeout configures the request timeout on the built http.Client.
func (b *SafeClientBuilder[S]) WithTimeout(d time.Duration) *SafeClientBuilder[S] {
	if d > 0 {
		b.timeout = d
	}
	return b
}

// WithTLSConfig clones and sets a custom tls.Config while enforcing non-insecure defaults under strict mode.
func (b *SafeClientBuilder[S]) WithTLSConfig(cfg *tls.Config) *SafeClientBuilder[S] {
	if cfg != nil {
		b.tlsConfig = cfg.Clone()
	} else {
		b.tlsConfig = nil
	}
	return b
}

// WithResolveOverrides configures validated host:port resolve overrides routed through netguard.
func (b *SafeClientBuilder[S]) WithResolveOverrides(overrides map[string]string) *SafeClientBuilder[S] {
	if len(overrides) == 0 {
		b.resolveOverrides = nil
		return b
	}
	cp := make(map[string]string, len(overrides))
	for k, v := range overrides {
		cp[k] = v
	}
	b.resolveOverrides = cp
	return b
}

// WithProxyURL configures an explicit proxy URL (ignored and cleared in strict SSRF mode).
func (b *SafeClientBuilder[S]) WithProxyURL(proxyURL *url.URL) *SafeClientBuilder[S] {
	if proxyURL != nil {
		u := *proxyURL
		b.proxyURL = &u
	} else {
		b.proxyURL = nil
	}
	return b
}

// WithDialGuard transitions the builder from Unchecked to DialGuarded using policy for netguard dialing.
func (b *SafeClientBuilder[Unchecked]) WithDialGuard(policy domain.SecurityPolicy) *SafeClientBuilder[DialGuarded] {
	if policy.SSRFMode == "" {
		policy.SSRFMode = domain.SSRFModeStrict
	}
	if policy.Mode == "" {
		policy.Mode = domain.ModeServer
	}
	return &SafeClientBuilder[DialGuarded]{
		policy:            policy,
		resolveOverrides:  b.resolveOverrides,
		timeout:           b.timeout,
		tlsConfig:         b.tlsConfig,
		proxyURL:          b.proxyURL,
		checkRedirect:     b.checkRedirect,
		hasDialGuard:      true,
		hasRedirectPolicy: false,
	}
}

// WithRedirectPolicy transitions the builder from DialGuarded to VerifiedClient.
// Passing nil installs NewCheckRedirect configured cleanly for the active SecurityPolicy.
func (b *SafeClientBuilder[DialGuarded]) WithRedirectPolicy(fn func(req *http.Request, via []*http.Request) error) *SafeClientBuilder[VerifiedClient] {
	policyCopy := b.policy
	if fn == nil {
		fn = NewCheckRedirect(RedirectPolicy{
			FollowRedirects: false,
			AllowedHosts:    b.policy.AllowedHosts,
			Role:            b.policy.Role,
			Policy:          &policyCopy,
		})
	}
	return &SafeClientBuilder[VerifiedClient]{
		policy:            b.policy,
		resolveOverrides:  b.resolveOverrides,
		timeout:           b.timeout,
		tlsConfig:         b.tlsConfig,
		proxyURL:          b.proxyURL,
		checkRedirect:     fn,
		hasDialGuard:      b.hasDialGuard,
		hasRedirectPolicy: true,
	}
}

// Build validates typestate completion and constructs the hardened *http.Client.
func (b *SafeClientBuilder[VerifiedClient]) Build() (*http.Client, error) {
	if b == nil || !b.hasDialGuard || !b.hasRedirectPolicy {
		return nil, errors.New("safe http client requires WithDialGuard and WithRedirectPolicy transitions")
	}
	policy := b.policy
	strict := netguard.IsStrict(policy)

	var tlsCfg *tls.Config
	if b.tlsConfig != nil {
		tlsCfg = b.tlsConfig.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.MinVersion == 0 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}
	if strict || !policy.AllowInsecureTLS {
		tlsCfg.InsecureSkipVerify = false
	}

	var proxyFn func(*http.Request) (*url.URL, error)
	if !strict && b.proxyURL != nil {
		proxyFn = http.ProxyURL(b.proxyURL)
	}

	tr := &http.Transport{
		Proxy:                 proxyFn, // nil in strict mode: never inherits http.ProxyFromEnvironment
		DialContext:           netguard.NewDialContext(policy, b.resolveOverrides),
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Timeout:       b.timeout,
		Transport:     tr,
		CheckRedirect: b.checkRedirect,
	}, nil
}
