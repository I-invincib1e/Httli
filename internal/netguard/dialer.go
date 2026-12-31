package netguard

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/I-invincib1e/httli/internal/domain"
)

var (
	// hardBlockedPrefixes cannot be overridden even when SecurityPolicy.AllowedCIDRs is configured.
	hardBlockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("169.254.0.0/16"),     // IPv4 link-local, AWS/GCP/Azure IMDS (169.254.169.254), ECS metadata (169.254.170.2)
		netip.MustParsePrefix("fd00:ec2::254/128"),  // AWS IMDS v6
		netip.MustParsePrefix("fe80::/10"),          // IPv6 link-local
		netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud IMDS
		netip.MustParsePrefix("127.0.0.0/8"),        // IPv4 loopback
		netip.MustParsePrefix("::1/128"),            // IPv6 loopback
		netip.MustParsePrefix("0.0.0.0/8"),          // Current network / unspecified v4
		netip.MustParsePrefix("::/128"),             // Unspecified v6
		netip.MustParsePrefix("::/96"),              // Deprecated IPv4-compatible IPv6
	}

	// blockedPrefixes are blocked by default in strict SSRF mode unless explicitly allowed via AllowedCIDRs.
	blockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),      // General CGNAT (Alibaba IMDS 100.100.100.200/32 is hard-blocked above)
		netip.MustParsePrefix("10.0.0.0/8"),         // RFC 1918
		netip.MustParsePrefix("172.16.0.0/12"),      // RFC 1918
		netip.MustParsePrefix("192.168.0.0/16"),     // RFC 1918
		netip.MustParsePrefix("fc00::/7"),           // IPv6 ULA
		netip.MustParsePrefix("64:ff9b::/96"),       // NAT64 well-known
		netip.MustParsePrefix("64:ff9b:1::/48"),     // NAT64 local-use
		netip.MustParsePrefix("2001::/32"),          // Teredo
		netip.MustParsePrefix("2002::/16"),          // 6to4
		netip.MustParsePrefix("224.0.0.0/4"),        // IPv4 multicast
		netip.MustParsePrefix("ff00::/8"),           // IPv6 multicast
		netip.MustParsePrefix("240.0.0.0/4"),        // IPv4 reserved
		netip.MustParsePrefix("255.255.255.255/32"), // IPv4 limited broadcast
	}

	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalUse  = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour      = netip.MustParsePrefix("2002::/16")
)

// IsStrict reports whether SSRF dial-time protection must be enforced for policy.
func IsStrict(policy domain.SecurityPolicy) bool {
	switch strings.ToLower(strings.TrimSpace(policy.SSRFMode)) {
	case domain.SSRFModeStrict:
		return true
	case domain.SSRFModeOff:
		return false
	default:
		// CLI mode allows localhost/private targets unless strict is requested;
		// server, MCP, or unspecified modes fail closed.
		return strings.ToLower(strings.TrimSpace(policy.Mode)) != domain.ModeCLI
	}
}

// Control returns a net.Dialer.Control callback that validates every dialed socket address
// at connect time against policy's SSRF rules.
func Control(policy domain.SecurityPolicy) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		if !IsStrict(policy) {
			return nil
		}
		if !isAllowedNetwork(network) {
			return &domain.PolicyError{
				Code: "ssrf_blocked_network",
				Err:  fmt.Errorf("blocked by SSRF guard: unsupported network %q", network),
			}
		}
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return &domain.PolicyError{
				Code: "ssrf_invalid_addr",
				Err:  fmt.Errorf("blocked by SSRF guard: invalid dialed address %q: %w", address, err),
			}
		}
		return CheckAddrPort(policy, ap)
	}
}

// NewDialer returns a net.Dialer configured with dial-time SSRF protection.
func NewDialer(policy domain.SecurityPolicy) *net.Dialer {
	return &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   Control(policy),
	}
}

// CheckAddrPort validates a parsed netip.AddrPort against policy.
func CheckAddrPort(policy domain.SecurityPolicy, ap netip.AddrPort) error {
	if !ap.IsValid() {
		return &domain.PolicyError{
			Code: "ssrf_invalid_addr",
			Err:  fmt.Errorf("blocked by SSRF guard: invalid address:port"),
		}
	}
	return ValidateAddr(policy, ap.Addr())
}

// ValidateAddr enforces SSRF IP blocking rules on addr.
// Loopback, link-local (169.254.0.0/16, fe80::/10), IMDS (169.254.169.254/32, 169.254.170.2/32,
// 100.100.100.200/32, fd00:ec2::254/128), unspecified addresses, and non-empty IPv6 Zone IDs
// remain hard-blocked even when AllowedCIDRs is set. Default-route (/0) AllowedCIDRs entries are ignored.
func ValidateAddr(policy domain.SecurityPolicy, addr netip.Addr) error {
	if !IsStrict(policy) {
		return nil
	}
	if !addr.IsValid() {
		return &domain.PolicyError{
			Code: "ssrf_invalid_addr",
			Err:  fmt.Errorf("blocked by SSRF guard: invalid IP address"),
		}
	}
	if addr.Zone() != "" {
		return &domain.PolicyError{
			Code: "ssrf_zone_id",
			Err:  fmt.Errorf("blocked by SSRF guard: IPv6 zone ID %q is not permitted", addr.Zone()),
		}
	}
	addr = addr.Unmap()
	if addr.Zone() != "" {
		return &domain.PolicyError{
			Code: "ssrf_zone_id",
			Err:  fmt.Errorf("blocked by SSRF guard: IPv6 zone ID %q is not permitted", addr.Zone()),
		}
	}

	if isHardBlocked(addr) {
		return &domain.PolicyError{
			Code: "ssrf_blocked",
			Err:  fmt.Errorf("blocked by SSRF guard: address %s is hard-blocked", addr),
		}
	}

	for _, allowed := range policy.AllowedCIDRs {
		if allowed.IsValid() && allowed.Bits() > 0 && allowed.Contains(addr) {
			return nil
		}
	}

	if isDefaultBlocked(addr) {
		return &domain.PolicyError{
			Code: "ssrf_blocked",
			Err:  fmt.Errorf("blocked by SSRF guard: address %s is not permitted", addr),
		}
	}
	return nil
}

func isHardBlocked(addr netip.Addr) bool {
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range hardBlockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	if addr.Is6() {
		b := addr.As16()
		if nat64WellKnown.Contains(addr) || nat64LocalUse.Contains(addr) {
			embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			if isHardBlocked(embedded) {
				return true
			}
		}
		if sixToFour.Contains(addr) {
			embedded := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
			if isHardBlocked(embedded) {
				return true
			}
		}
	}
	return false
}

func isDefaultBlocked(addr netip.Addr) bool {
	if addr.IsPrivate() ||
		addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsLoopback() ||
		addr.IsUnspecified() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func isAllowedNetwork(network string) bool {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
		return true
	default:
		return false
	}
}

type resolveTarget struct {
	addr netip.Addr
	port string
	raw  string
}

func sanitizeAllowedCIDRPolicy(policy domain.SecurityPolicy) domain.SecurityPolicy {
	if len(policy.AllowedCIDRs) == 0 {
		return policy
	}
	filtered := make([]netip.Prefix, 0, len(policy.AllowedCIDRs))
	for _, p := range policy.AllowedCIDRs {
		if p.IsValid() && p.Bits() > 0 {
			filtered = append(filtered, p)
		}
	}
	policy.AllowedCIDRs = filtered
	return policy
}

// NewDialContext constructs a DialContext function wired with netguard's dial-time Control
// and pre-dial validation for any --resolve overrides.
func NewDialContext(policy domain.SecurityPolicy, resolveOverrides map[string]string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	policy = sanitizeAllowedCIDRPolicy(policy)
	dialer := NewDialer(policy)
	normalizedOverrides := normalizeResolveOverrides(resolveOverrides)
	strict := IsStrict(policy)

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			if strict {
				return nil, &domain.PolicyError{
					Code: "ssrf_invalid_addr",
					Err:  fmt.Errorf("blocked by SSRF guard: invalid target %q: %w", addr, err),
				}
			}
			return dialer.DialContext(ctx, network, addr)
		}

		normHost := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
		if overrideVal, ok := lookupResolveOverride(normalizedOverrides, normHost, port); ok {
			candidates, parseErr := parseOverrideTargets(overrideVal, port, strict)
			if parseErr != nil {
				return nil, parseErr
			}
			if strict {
				for _, cand := range candidates {
					if !cand.addr.IsValid() {
						return nil, &domain.PolicyError{
							Code: "ssrf_invalid_resolve",
							Err:  fmt.Errorf("blocked by SSRF guard: invalid resolve override %q", cand.raw),
						}
					}
					if err := ValidateAddr(policy, cand.addr); err != nil {
						return nil, err
					}
				}
			}

			var lastErr error
			for _, cand := range candidates {
				dialTarget := ""
				if cand.addr.IsValid() {
					dialTarget = net.JoinHostPort(cand.addr.String(), cand.port)
				} else {
					dialTarget = net.JoinHostPort(cand.raw, cand.port)
				}
				conn, dialErr := dialer.DialContext(ctx, network, dialTarget)
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		}

		if strict {
			if ip, ipErr := netip.ParseAddr(strings.Trim(host, "[]")); ipErr == nil {
				if err := ValidateAddr(policy, ip); err != nil {
					return nil, err
				}
			}
		}

		return dialer.DialContext(ctx, network, addr)
	}
}

func normalizeResolveOverrides(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		trimmedKey := strings.TrimSpace(k)
		if trimmedKey == "" {
			continue
		}
		if h, p, err := net.SplitHostPort(trimmedKey); err == nil {
			norm := strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]")) + ":" + strings.TrimSpace(p)
			out[norm] = strings.TrimSpace(v)
			continue
		}
		norm := strings.ToLower(strings.Trim(trimmedKey, "[]"))
		out[norm] = strings.TrimSpace(v)
	}
	return out
}

func lookupResolveOverride(overrides map[string]string, normHost, port string) (string, bool) {
	if len(overrides) == 0 {
		return "", false
	}
	if v, ok := overrides[normHost+":"+port]; ok && v != "" {
		return v, true
	}
	if v, ok := overrides[normHost]; ok && v != "" {
		return v, true
	}
	return "", false
}

func parseOverrideTargets(rawVal, defaultPort string, strict bool) ([]resolveTarget, error) {
	parts := strings.Split(rawVal, ",")
	targets := make([]resolveTarget, 0, len(parts))
	for _, rawPart := range parts {
		tok := strings.TrimSpace(rawPart)
		if tok == "" {
			continue
		}
		if ap, err := netip.ParseAddrPort(tok); err == nil {
			targets = append(targets, resolveTarget{
				addr: ap.Addr(),
				port: fmt.Sprintf("%d", ap.Port()),
				raw:  tok,
			})
			continue
		}
		unbracketed := tok
		if strings.HasPrefix(unbracketed, "[") && strings.HasSuffix(unbracketed, "]") {
			unbracketed = unbracketed[1 : len(unbracketed)-1]
		}
		if addr, err := netip.ParseAddr(unbracketed); err == nil {
			targets = append(targets, resolveTarget{
				addr: addr,
				port: defaultPort,
				raw:  tok,
			})
			continue
		}
		if strict {
			return nil, &domain.PolicyError{
				Code: "ssrf_invalid_resolve",
				Err:  fmt.Errorf("blocked by SSRF guard: resolve override %q must be a literal IP address", tok),
			}
		}
		// In non-strict CLI mode, allow hostname:port or hostname overrides.
		if h, p, err := net.SplitHostPort(tok); err == nil {
			targets = append(targets, resolveTarget{port: p, raw: h})
		} else {
			targets = append(targets, resolveTarget{port: defaultPort, raw: unbracketed})
		}
	}
	if len(targets) == 0 {
		return nil, &domain.PolicyError{
			Code: "ssrf_invalid_resolve",
			Err:  fmt.Errorf("blocked by SSRF guard: empty resolve override"),
		}
	}
	return targets, nil
}
