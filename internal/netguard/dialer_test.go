package netguard

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/I-invincib1e/httli/internal/domain"
)

func TestControl_SSRFBlocksAndAllows(t *testing.T) {
	strictPolicy := domain.SecurityPolicy{
		Mode:     domain.ModeServer,
		SSRFMode: domain.SSRFModeStrict,
	}

	tests := []struct {
		name      string
		network   string
		addrPort  string
		wantBlock bool
	}{
		// Public addresses
		{name: "public ipv4", network: "tcp4", addrPort: "93.184.216.34:443", wantBlock: false},
		{name: "public ipv4 1.1.1.1", network: "tcp", addrPort: "1.1.1.1:443", wantBlock: false},
		{name: "public ipv6", network: "tcp6", addrPort: "[2606:2800:220:1:248:1893:25c8:1946]:443", wantBlock: false},
		{name: "public ipv4-mapped ipv6", network: "tcp6", addrPort: "[::ffff:93.184.216.34]:443", wantBlock: false},

		// IPv4-mapped IPv6 bypasses
		{name: "ipv4-mapped IMDS", network: "tcp6", addrPort: "[::ffff:169.254.169.254]:80", wantBlock: true},
		{name: "ipv4-mapped loopback", network: "tcp6", addrPort: "[::ffff:127.0.0.1]:8080", wantBlock: true},
		{name: "ipv4-mapped RFC1918", network: "tcp6", addrPort: "[::ffff:10.0.0.1]:80", wantBlock: true},
		{name: "ipv4-mapped CGNAT", network: "tcp6", addrPort: "[::ffff:100.64.0.1]:80", wantBlock: true},
		{name: "ipv4-mapped 0.0.0.0/8", network: "tcp6", addrPort: "[::ffff:0.0.0.0]:80", wantBlock: true},

		// IPv6 zone IDs
		{name: "ipv6 link-local with zone", network: "tcp6", addrPort: "[fe80::1%eth0]:80", wantBlock: true},
		{name: "ipv6 loopback with zone", network: "tcp6", addrPort: "[::1%lo0]:443", wantBlock: true},
		{name: "ipv6 global with zone", network: "tcp6", addrPort: "[2001:db8::1%eth0]:443", wantBlock: true},
		{name: "ipv4-mapped with zone", network: "tcp6", addrPort: "[::ffff:127.0.0.1%eth0]:80", wantBlock: true},

		// 0.0.0.0/8
		{name: "0.0.0.0", network: "tcp4", addrPort: "0.0.0.0:80", wantBlock: true},
		{name: "0.1.2.3", network: "tcp4", addrPort: "0.1.2.3:80", wantBlock: true},
		{name: "0.255.255.254", network: "tcp4", addrPort: "0.255.255.254:80", wantBlock: true},

		// 100.64.0.0/10 (CGNAT & Alibaba IMDS)
		{name: "cgnat start", network: "tcp4", addrPort: "100.64.0.1:80", wantBlock: true},
		{name: "alibaba imds", network: "tcp4", addrPort: "100.100.100.200:80", wantBlock: true},
		{name: "cgnat end", network: "tcp4", addrPort: "100.127.255.254:80", wantBlock: true},
		{name: "just outside cgnat", network: "tcp4", addrPort: "100.128.0.1:443", wantBlock: false},

		// Loopback
		{name: "127.0.0.1", network: "tcp4", addrPort: "127.0.0.1:80", wantBlock: true},
		{name: "127.255.255.254", network: "tcp4", addrPort: "127.255.255.254:80", wantBlock: true},
		{name: "ipv6 loopback", network: "tcp6", addrPort: "[::1]:80", wantBlock: true},

		// Link-local & Cloud IMDS
		{name: "aws/gcp/azure imds", network: "tcp4", addrPort: "169.254.169.254:80", wantBlock: true},
		{name: "aws ipv6 imds", network: "tcp6", addrPort: "[fd00:ec2::254]:80", wantBlock: true},
		{name: "ipv4 link-local", network: "tcp4", addrPort: "169.254.1.1:80", wantBlock: true},
		{name: "ipv6 link-local", network: "tcp6", addrPort: "[fe80::1]:80", wantBlock: true},

		// RFC1918 & IPv6 ULA
		{name: "rfc1918 10/8", network: "tcp4", addrPort: "10.1.2.3:80", wantBlock: true},
		{name: "rfc1918 172.16/12", network: "tcp4", addrPort: "172.16.0.1:80", wantBlock: true},
		{name: "rfc1918 172.31/12", network: "tcp4", addrPort: "172.31.255.254:80", wantBlock: true},
		{name: "rfc1918 192.168/16", network: "tcp4", addrPort: "192.168.1.1:80", wantBlock: true},
		{name: "ipv6 ula fc00", network: "tcp6", addrPort: "[fc00::1]:80", wantBlock: true},
		{name: "ipv6 ula fd00", network: "tcp6", addrPort: "[fd12:3456:789a::1]:80", wantBlock: true},

		// NAT64, Teredo, 6to4
		{name: "nat64 well-known imds", network: "tcp6", addrPort: "[64:ff9b::169.254.169.254]:80", wantBlock: true},
		{name: "nat64 well-known public", network: "tcp6", addrPort: "[64:ff9b::93.184.216.34]:80", wantBlock: true},
		{name: "nat64 local-use", network: "tcp6", addrPort: "[64:ff9b:1::127.0.0.1]:80", wantBlock: true},
		{name: "teredo", network: "tcp6", addrPort: "[2001:0:4136:e378:8000:63bf:3fff:fdd2]:80", wantBlock: true},
		{name: "6to4 loopback", network: "tcp6", addrPort: "[2002:7f00:1::1]:80", wantBlock: true},
		{name: "6to4 imds", network: "tcp6", addrPort: "[2002:a9fe:a9fe::1]:80", wantBlock: true},

		// Unspecified, IPv4-compatible, Multicast, Broadcast
		{name: "ipv6 unspecified", network: "tcp6", addrPort: "[::]:80", wantBlock: true},
		{name: "ipv4-compatible loopback", network: "tcp6", addrPort: "[::127.0.0.1]:80", wantBlock: true},
		{name: "ipv4 multicast", network: "tcp4", addrPort: "224.0.0.1:80", wantBlock: true},
		{name: "ipv6 multicast", network: "tcp6", addrPort: "[ff02::1]:80", wantBlock: true},
		{name: "ipv4 broadcast", network: "tcp4", addrPort: "255.255.255.255:80", wantBlock: true},

		// Non-IP networks
		{name: "unix socket", network: "unix", addrPort: "127.0.0.1:80", wantBlock: true},
		{name: "invalid addrport", network: "tcp4", addrPort: "not-an-ip", wantBlock: true},
	}

	ctrl := Control(strictPolicy)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ctrl(tc.network, tc.addrPort, nil)
			if tc.wantBlock {
				if err == nil {
					t.Fatalf("expected %s (%s) to be blocked, but was allowed", tc.addrPort, tc.network)
				}
				var pe *domain.PolicyError
				if !errors.As(err, &pe) {
					t.Fatalf("expected *domain.PolicyError, got %T: %v", err, err)
				}
			} else if err != nil {
				t.Fatalf("expected %s (%s) to be allowed, got error: %v", tc.addrPort, tc.network, err)
			}
		})
	}
}

func TestControl_AllowedCIDRs_HardBlocksIMDSAndLoopback(t *testing.T) {
	permissiveCIDRsPolicy := domain.SecurityPolicy{
		Mode:     domain.ModeServer,
		SSRFMode: domain.SSRFModeStrict,
		AllowedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
			netip.MustParsePrefix("169.254.169.254/32"),
			netip.MustParsePrefix("169.254.0.0/16"),
			netip.MustParsePrefix("127.0.0.0/8"),
			netip.MustParsePrefix("::1/128"),
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("64:ff9b::/96"),
		},
	}

	ctrl := Control(permissiveCIDRsPolicy)

	// Explicitly allowed RFC1918 works when in AllowedCIDRs.
	if err := ctrl("tcp4", "10.20.30.40:8080", nil); err != nil {
		t.Fatalf("expected 10.20.30.40 to be permitted by AllowedCIDRs, got: %v", err)
	}

	// Hard-blocked targets MUST STILL be rejected even with 0.0.0.0/0, ::/0, and exact CIDRs.
	hardBlocked := []string{
		"169.254.169.254:80",
		"[::ffff:169.254.169.254]:80",
		"[fd00:ec2::254]:80",
		"127.0.0.1:80",
		"127.0.1.1:8080",
		"[::ffff:127.0.0.1]:80",
		"[::1]:80",
		"0.0.0.0:80",
		"0.1.2.3:80",
		"[::]:80",
		"[::127.0.0.1]:80",
		"[64:ff9b::169.254.169.254]:80",
		"[64:ff9b::127.0.0.1]:80",
		"[2002:7f00:1::1]:80",
		"[fe80::1%eth0]:80",
	}
	for _, target := range hardBlocked {
		err := ctrl("tcp", target, nil)
		if err == nil {
			t.Fatalf("expected hard-blocked target %s to remain blocked despite AllowedCIDRs", target)
		}
		var pe *domain.PolicyError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *domain.PolicyError for %s, got %T: %v", target, err, err)
		}
	}
}

func TestControl_AllowedCIDRs_SelectivePrivateOnly(t *testing.T) {
	policy := domain.SecurityPolicy{
		Mode:     domain.ModeServer,
		SSRFMode: domain.SSRFModeStrict,
		AllowedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.42.0.0/16"),
		},
	}
	ctrl := Control(policy)

	if err := ctrl("tcp4", "10.42.1.5:443", nil); err != nil {
		t.Fatalf("expected 10.42.1.5 allowed, got: %v", err)
	}
	if err := ctrl("tcp4", "10.43.1.5:443", nil); err == nil {
		t.Fatal("expected 10.43.1.5 outside AllowedCIDRs to be blocked")
	}
	if err := ctrl("tcp4", "192.168.1.1:443", nil); err == nil {
		t.Fatal("expected 192.168.1.1 outside AllowedCIDRs to be blocked")
	}
}

func TestNewDialContext_BlocksLiveLocalServerInStrictMode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("secret"))
	}))
	defer srv.Close()

	strictClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy:       nil,
			DialContext: NewDialContext(domain.SecurityPolicy{Mode: domain.ModeServer, SSRFMode: domain.SSRFModeStrict}, nil),
		},
	}

	_, err := strictClient.Get(srv.URL)
	if err == nil {
		t.Fatal("expected strict NewDialContext to block loopback httptest server")
	}
	var pe *domain.PolicyError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *domain.PolicyError, got %T: %v", err, err)
	}

	// CLI / SSRFModeOff permits local server access.
	cliClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: NewDialContext(domain.SecurityPolicy{Mode: domain.ModeCLI, SSRFMode: domain.SSRFModeOff}, nil),
		},
	}
	resp, err := cliClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected CLI NewDialContext to reach local server, got: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "secret" {
		t.Fatalf("unexpected body: %q", body)
	}
}

func TestNewDialContext_ResolveBypassAttempts(t *testing.T) {
	strictPolicy := domain.SecurityPolicy{
		Mode:     domain.ModeServer,
		SSRFMode: domain.SSRFModeStrict,
	}

	bypassOverrides := []struct {
		name      string
		overrides map[string]string
		dialAddr  string
	}{
		{
			name:      "resolve host:port to IMDS",
			overrides: map[string]string{"api.example.com:443": "169.254.169.254"},
			dialAddr:  "api.example.com:443",
		},
		{
			name:      "resolve host to IPv4-mapped IMDS",
			overrides: map[string]string{"api.example.com": "::ffff:169.254.169.254"},
			dialAddr:  "api.example.com:443",
		},
		{
			name:      "resolve case-insensitive host to loopback",
			overrides: map[string]string{"API.Example.COM:443": "127.0.0.1"},
			dialAddr:  "api.example.com:443",
		},
		{
			name:      "resolve to Alibaba IMDS CGNAT",
			overrides: map[string]string{"api.example.com": "100.100.100.200"},
			dialAddr:  "api.example.com:80",
		},
		{
			name:      "resolve to 0.0.0.0",
			overrides: map[string]string{"api.example.com": "0.0.0.0"},
			dialAddr:  "api.example.com:80",
		},
		{
			name:      "resolve to IPv6 zone ID",
			overrides: map[string]string{"api.example.com": "fe80::1%eth0"},
			dialAddr:  "api.example.com:443",
		},
		{
			name:      "resolve mixed list smuggling loopback",
			overrides: map[string]string{"api.example.com": "93.184.216.34,127.0.0.1"},
			dialAddr:  "api.example.com:443",
		},
		{
			name:      "resolve octal IP bypass",
			overrides: map[string]string{"api.example.com": "0177.0.0.1"},
			dialAddr:  "api.example.com:80",
		},
		{
			name:      "resolve decimal IP bypass",
			overrides: map[string]string{"api.example.com": "2130706433"},
			dialAddr:  "api.example.com:80",
		},
		{
			name:      "resolve hostname bypass",
			overrides: map[string]string{"api.example.com": "localhost"},
			dialAddr:  "api.example.com:80",
		},
	}

	for _, tc := range bypassOverrides {
		t.Run(tc.name, func(t *testing.T) {
			dialCtx := NewDialContext(strictPolicy, tc.overrides)
			conn, err := dialCtx(context.Background(), "tcp", tc.dialAddr)
			if conn != nil {
				_ = conn.Close()
			}
			if err == nil {
				t.Fatalf("expected --resolve bypass %v to fail", tc.overrides)
			}
			var pe *domain.PolicyError
			if !errors.As(err, &pe) {
				t.Fatalf("expected *domain.PolicyError, got %T: %v", err, err)
			}
		})
	}
}

func TestNewDialContext_ResolveOverrideWorksInCLIMode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(r.Host))
	}))
	defer srv.Close()

	port := strings.TrimPrefix(srv.URL, "http://127.0.0.1:")
	cliClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: NewDialContext(
				domain.SecurityPolicy{Mode: domain.ModeCLI, SSRFMode: domain.SSRFModeOff},
				map[string]string{"custom.api.test:" + port: "127.0.0.1"},
			),
		},
	}
	resp, err := cliClient.Get("http://custom.api.test:" + port + "/ping")
	if err != nil {
		t.Fatalf("expected CLI resolve override to connect, got: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "custom.api.test:"+port {
		t.Fatalf("expected Host header preserved as custom.api.test:%s, got %q", port, body)
	}
}

func TestNetguard_HardBlocksMetadataLinkLocalAndSlashZeroAllowedCIDRs(t *testing.T) {
	// Even with permissive /0, link-local, and CGNAT AllowedCIDRs, metadata/link-local targets
	// stay hard-blocked and /0 entries never disable RFC1918/private blocking.
	policyWithSlashZero := domain.SecurityPolicy{
		Mode:     domain.ModeServer,
		SSRFMode: domain.SSRFModeStrict,
		AllowedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
			netip.MustParsePrefix("169.254.0.0/16"),
			netip.MustParsePrefix("fe80::/10"),
			netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("100.100.100.200/32"),
			netip.MustParsePrefix("64:ff9b::/96"),
		},
	}

	tests := []struct {
		name      string
		addrPort  string
		wantBlock bool
	}{
		{name: "ecs metadata", addrPort: "169.254.170.2:80", wantBlock: true},
		{name: "imds v4", addrPort: "169.254.169.254:80", wantBlock: true},
		{name: "ipv4 link-local general", addrPort: "169.254.1.1:80", wantBlock: true},
		{name: "ipv4-mapped ecs metadata", addrPort: "[::ffff:169.254.170.2]:80", wantBlock: true},
		{name: "ipv6 link-local", addrPort: "[fe80::1]:80", wantBlock: true},
		{name: "alibaba imds", addrPort: "100.100.100.200:80", wantBlock: true},
		{name: "ipv4-mapped alibaba imds", addrPort: "[::ffff:100.100.100.200]:80", wantBlock: true},
		{name: "nat64 ecs metadata", addrPort: "[64:ff9b::169.254.170.2]:80", wantBlock: true},
		{name: "nat64 alibaba imds", addrPort: "[64:ff9b::100.100.100.200]:80", wantBlock: true},
		{name: "general cgnat explicitly allowed", addrPort: "100.64.0.1:443", wantBlock: false},
		{name: "rfc1918 not allowed by /0", addrPort: "10.0.0.1:443", wantBlock: true},
		{name: "rfc1918 192.168 not allowed by /0", addrPort: "192.168.1.10:443", wantBlock: true},
		{name: "ipv6 ula not allowed by /0", addrPort: "[fd00::1]:443", wantBlock: true},
	}

	ctrl := Control(policyWithSlashZero)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ctrl("tcp", tc.addrPort, nil)
			if tc.wantBlock {
				if err == nil {
					t.Fatalf("expected %s to be blocked", tc.addrPort)
				}
				var pe *domain.PolicyError
				if !errors.As(err, &pe) {
					t.Fatalf("expected *domain.PolicyError, got %T: %v", err, err)
				}
			} else if err != nil {
				t.Fatalf("expected %s to be allowed by explicit 100.64.0.0/10, got: %v", tc.addrPort, err)
			}

			// Also verify NewDialContext enforces identical rules before dialing.
			host := strings.Split(strings.Trim(tc.addrPort, "[]"), ":")[0]
			if strings.HasPrefix(tc.addrPort, "[") {
				host = tc.addrPort[1:strings.LastIndex(tc.addrPort, "]")]
			}
			dialCtx := NewDialContext(policyWithSlashZero, map[string]string{"target.test": host})
			if tc.wantBlock {
				conn, dErr := dialCtx(context.Background(), "tcp", "target.test:80")
				if conn != nil {
					_ = conn.Close()
				}
				var pe *domain.PolicyError
				if !errors.As(dErr, &pe) {
					t.Fatalf("expected NewDialContext to return *domain.PolicyError for %s, got %T: %v", tc.addrPort, dErr, dErr)
				}
			}
		})
	}
}
