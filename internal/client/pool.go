package client

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/I-invincib1e/httli/internal/domain"
	"github.com/I-invincib1e/httli/internal/netguard"
)

// TransportKey uniquely isolates pooled *http.Transport instances by TLS, proxy, DNS override, and security policy.
type TransportKey struct {
	TLSConfigHash string
	ProxyHash     string
	ResolveHash   string
	PolicyHash    string
}

// TransportOptions describes the transport configuration requested from a TransportPool.
type TransportOptions struct {
	Policy   domain.SecurityPolicy
	TLS      *domain.TLSProfile
	ProxyURL string
	Resolve  map[string]string
}

// TransportPool safely caches and reuses *http.Transport instances across run-all, diff, and serve workers.
type TransportPool struct {
	mu         sync.RWMutex
	transports map[TransportKey]*http.Transport
}

// NewTransportPool creates an initialized, thread-safe TransportPool.
func NewTransportPool() *TransportPool {
	return &TransportPool{
		transports: make(map[TransportKey]*http.Transport),
	}
}

// Len returns the number of distinct transports currently cached in the pool.
func (p *TransportPool) Len() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.transports)
}

// CloseIdleConnections closes idle connections on all pooled transports.
func (p *TransportPool) CloseIdleConnections() {
	p.mu.RLock()
	trs := make([]*http.Transport, 0, len(p.transports))
	for _, tr := range p.transports {
		trs = append(trs, tr)
	}
	p.mu.RUnlock()
	for _, tr := range trs {
		tr.CloseIdleConnections()
	}
}

// Get returns a pooled *http.Transport matching opts, creating one safely if absent.
func (p *TransportPool) Get(opts TransportOptions) (*http.Transport, error) {
	tr, _, err := p.GetWithKey(opts)
	return tr, err
}

// GetWithKey returns a pooled *http.Transport and its computed TransportKey.
func (p *TransportPool) GetWithKey(opts TransportOptions) (*http.Transport, TransportKey, error) {
	prepared, err := prepareTransportSpec(opts)
	if err != nil {
		return nil, TransportKey{}, err
	}

	p.mu.RLock()
	existing, ok := p.transports[prepared.key]
	p.mu.RUnlock()
	if ok {
		return existing, prepared.key, nil
	}

	tr := buildTransport(prepared)

	p.mu.Lock()
	if existing, ok := p.transports[prepared.key]; ok {
		p.mu.Unlock()
		return existing, prepared.key, nil
	}
	p.transports[prepared.key] = tr
	p.mu.Unlock()
	return tr, prepared.key, nil
}

// ComputeKey computes the canonical TransportKey for opts after validating policy/TLS/proxy settings.
func (p *TransportPool) ComputeKey(opts TransportOptions) (TransportKey, error) {
	prepared, err := prepareTransportSpec(opts)
	if err != nil {
		return TransportKey{}, err
	}
	return prepared.key, nil
}

// NewHTTPClient returns an *http.Client backed by a pooled transport and hardened CheckRedirect.
func (p *TransportPool) NewHTTPClient(opts TransportOptions, redirectOpts RedirectPolicy, timeout time.Duration) (*http.Client, error) {
	tr, err := p.Get(opts)
	if err != nil {
		return nil, err
	}
	if redirectOpts.Policy == nil {
		policyCopy := opts.Policy
		redirectOpts.Policy = &policyCopy
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: NewCheckRedirect(redirectOpts),
	}, nil
}

type preparedTransportSpec struct {
	key             TransportKey
	effectivePolicy domain.SecurityPolicy
	tlsConfig       *tls.Config
	proxyFunc       func(*http.Request) (*url.URL, error)
	resolveCopy     map[string]string
}

func prepareTransportSpec(opts TransportOptions) (*preparedTransportSpec, error) {
	effectivePolicy := normalizeEffectivePolicy(opts.Policy)

	tlsHash, tlsCfg, err := buildTLSConfigAndHash(effectivePolicy, opts.TLS)
	if err != nil {
		return nil, err
	}

	proxyHash, proxyFunc, err := buildProxyAndHash(effectivePolicy, opts.ProxyURL)
	if err != nil {
		return nil, err
	}

	resolveHash, resolveCopy := normalizeResolveAndHash(opts.Resolve)
	policyHash := hashPolicy(effectivePolicy)

	return &preparedTransportSpec{
		key: TransportKey{
			TLSConfigHash: tlsHash,
			ProxyHash:     proxyHash,
			ResolveHash:   resolveHash,
			PolicyHash:    policyHash,
		},
		effectivePolicy: effectivePolicy,
		tlsConfig:       tlsCfg,
		proxyFunc:       proxyFunc,
		resolveCopy:     resolveCopy,
	}, nil
}

func buildTransport(spec *preparedTransportSpec) *http.Transport {
	tr := &http.Transport{
		Proxy:                 spec.proxyFunc,
		DialContext:           netguard.NewDialContext(spec.effectivePolicy, spec.resolveCopy),
		DialTLSContext:        nil, // Never bypass DialContext/netguard via DialTLSContext
		TLSClientConfig:       spec.tlsConfig,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if spec.effectivePolicy.SSRFMode == domain.SSRFModeStrict {
		// Hard guarantee: strict/server mode never inherits proxy env vars.
		tr.Proxy = nil
	}
	return tr
}

func normalizeEffectivePolicy(policy domain.SecurityPolicy) domain.SecurityPolicy {
	out := policy
	if strings.EqualFold(strings.TrimSpace(out.SSRFMode), domain.SSRFModeStrict) {
		out.SSRFMode = domain.SSRFModeStrict
	} else {
		out.SSRFMode = domain.SSRFModeOff
	}
	if len(policy.AllowedCIDRs) > 0 {
		out.AllowedCIDRs = append([]netip.Prefix(nil), policy.AllowedCIDRs...)
	}
	return out
}

func allowInsecureTLS(policy domain.SecurityPolicy) bool {
	if policy.AllowInsecureTLS {
		return true
	}
	mode := strings.ToLower(strings.TrimSpace(policy.Mode))
	role := strings.ToLower(strings.TrimSpace(policy.Role))
	if (mode == domain.ModeCLI || mode == "") &&
		policy.SSRFMode != domain.SSRFModeStrict &&
		role != domain.RoleRunner &&
		role != domain.RoleViewer {
		return true
	}
	return false
}

func allowLocalFiles(policy domain.SecurityPolicy) bool {
	if policy.AllowLocalFiles {
		return true
	}
	mode := strings.ToLower(strings.TrimSpace(policy.Mode))
	role := strings.ToLower(strings.TrimSpace(policy.Role))
	if (mode == domain.ModeCLI || mode == "") &&
		policy.SSRFMode != domain.SSRFModeStrict &&
		role != domain.RoleRunner &&
		role != domain.RoleViewer {
		return true
	}
	return false
}

func buildTLSConfigAndHash(policy domain.SecurityPolicy, profile *domain.TLSProfile) (string, *tls.Config, error) {
	if profile == nil || (!profile.Insecure && strings.TrimSpace(profile.CACert) == "" && len(profile.CACertPEM) == 0 && strings.TrimSpace(profile.ClientCert) == "" && strings.TrimSpace(profile.ClientKey) == "") {
		return sha256Hex("tls:default"), nil, nil
	}

	if profile.Insecure && !allowInsecureTLS(policy) {
		return "", nil, &domain.PolicyError{
			Code: "insecure_tls_blocked",
			Err:  fmt.Errorf("blocked by security policy: insecure TLS (-k/--insecure) is prohibited"),
		}
	}

	caPath := strings.TrimSpace(profile.CACert)
	clientCertPath := strings.TrimSpace(profile.ClientCert)
	clientKeyPath := strings.TrimSpace(profile.ClientKey)

	if (caPath != "" || clientCertPath != "" || clientKeyPath != "") && !allowLocalFiles(policy) {
		return "", nil, &domain.PolicyError{
			Code: "local_files_disabled",
			Err:  fmt.Errorf("blocked by security policy: local TLS certificate files are disabled"),
		}
	}

	if (clientCertPath == "") != (clientKeyPath == "") {
		return "", nil, fmt.Errorf("both client_cert and client_key must be provided for mTLS")
	}

	h := sha256.New()
	_, _ = fmt.Fprintf(h, "insecure=%t;", profile.Insecure)

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if profile.Insecure {
		tlsCfg.InsecureSkipVerify = true
	}

	var caPEM []byte
	if len(profile.CACertPEM) > 0 {
		caPEM = append(caPEM, profile.CACertPEM...)
		_, _ = fmt.Fprintf(h, "capem=%s;", sha256HexBytes(profile.CACertPEM))
	}
	if caPath != "" {
		fileBytes, err := os.ReadFile(caPath)
		if err != nil {
			return "", nil, fmt.Errorf("failed to read CA cert %q: %w", caPath, err)
		}
		if len(caPEM) > 0 && caPEM[len(caPEM)-1] != '\n' {
			caPEM = append(caPEM, '\n')
		}
		caPEM = append(caPEM, fileBytes...)
		_, _ = fmt.Fprintf(h, "cafile=%s:%s;", caPath, sha256HexBytes(fileBytes))
	}
	if len(caPEM) > 0 {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return "", nil, fmt.Errorf("custom CA configuration contains no valid PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}

	if clientCertPath != "" && clientKeyPath != "" {
		certBytes, err := os.ReadFile(clientCertPath)
		if err != nil {
			return "", nil, fmt.Errorf("failed to read client cert %q: %w", clientCertPath, err)
		}
		keyBytes, err := os.ReadFile(clientKeyPath)
		if err != nil {
			return "", nil, fmt.Errorf("failed to read client key %q: %w", clientKeyPath, err)
		}
		pair, err := tls.X509KeyPair(certBytes, keyBytes)
		if err != nil {
			return "", nil, fmt.Errorf("invalid mTLS client keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{pair}
		_, _ = fmt.Fprintf(h, "mtls=%s:%s:%s:%s;", clientCertPath, sha256HexBytes(certBytes), clientKeyPath, sha256HexBytes(keyBytes))
	}

	return hex.EncodeToString(h.Sum(nil)), tlsCfg, nil
}

func buildProxyAndHash(policy domain.SecurityPolicy, rawProxyURL string) (string, func(*http.Request) (*url.URL, error), error) {
	trimmed := strings.TrimSpace(rawProxyURL)
	if policy.SSRFMode == domain.SSRFModeStrict {
		if trimmed != "" {
			return "", nil, &domain.PolicyError{
				Code: "proxy_blocked_strict",
				Err:  fmt.Errorf("blocked by SSRF guard: custom proxy URLs are prohibited in strict SSRF mode"),
			}
		}
		return sha256Hex("proxy:strict-nil"), nil, nil
	}

	if trimmed == "" {
		return sha256Hex("proxy:env"), http.ProxyFromEnvironment, nil
	}

	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "", nil, fmt.Errorf("invalid proxy URL %q", rawProxyURL)
	}
	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	switch scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return "", nil, fmt.Errorf("unsupported proxy scheme %q", parsed.Scheme)
	}
	return sha256Hex("proxy:url:" + parsed.String()), http.ProxyURL(parsed), nil
}

func normalizeResolveAndHash(resolve map[string]string) (string, map[string]string) {
	if len(resolve) == 0 {
		return sha256Hex("resolve:none"), nil
	}
	copied := make(map[string]string, len(resolve))
	keys := make([]string, 0, len(resolve))
	for k, v := range resolve {
		nk := normalizeResolveKey(k)
		if nk == "" {
			continue
		}
		copied[nk] = strings.TrimSpace(v)
		keys = append(keys, nk)
	}
	if len(copied) == 0 {
		return sha256Hex("resolve:none"), nil
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		_, _ = fmt.Fprintf(h, "%q=%q;", k, copied[k])
	}
	return hex.EncodeToString(h.Sum(nil)), copied
}

func normalizeResolveKey(k string) string {
	trimmed := strings.TrimSpace(k)
	if trimmed == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(trimmed); err == nil {
		return strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]")) + ":" + strings.TrimSpace(p)
	}
	return strings.ToLower(strings.Trim(trimmed, "[]"))
}

func hashPolicy(policy domain.SecurityPolicy) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "mode=%q;ssrf=%q;insecure=%t;localfiles=%t;",
		strings.ToLower(strings.TrimSpace(policy.Mode)),
		policy.SSRFMode,
		policy.AllowInsecureTLS,
		policy.AllowLocalFiles,
	)
	if len(policy.AllowedCIDRs) > 0 {
		cidrs := make([]string, 0, len(policy.AllowedCIDRs))
		for _, p := range policy.AllowedCIDRs {
			if p.IsValid() {
				cidrs = append(cidrs, p.String())
			}
		}
		sort.Strings(cidrs)
		for _, c := range cidrs {
			_, _ = fmt.Fprintf(h, "cidr=%s;", c)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func sha256Hex(s string) string {
	return sha256HexBytes([]byte(s))
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
