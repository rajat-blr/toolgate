package vault

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var (
	ErrEgressBlocked = errors.New("egress blocked by host allowlist or SSRF policy")
)

var blockedMetadataPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"), // Cloud metadata (AWS/GCP/Azure) & IPv4 link-local
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("0.0.0.0/8"),      // Unspecified network
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT / shared address space
}

var privatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// EgressGuard validates outbound MCP URLs and blocks SSRF at both URL and resolved-IP layers.
type EgressGuard struct {
	AllowLoopback bool
	AllowPrivate  bool
	Timeout       time.Duration
}

func NewEgressGuard(allowLoopback, allowPrivate bool) *EgressGuard {
	return &EgressGuard{
		AllowLoopback: allowLoopback,
		AllowPrivate:  allowPrivate,
		Timeout:       15 * time.Second,
	}
}

// ValidateTarget checks URL scheme, host allowlist, and literal IP restrictions.
func (g *EgressGuard) ValidateTarget(rawURL string, allowedHosts []string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid url: %v", ErrEgressBlocked, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrEgressBlocked, u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: empty hostname", ErrEgressBlocked)
	}

	// Never allow metadata/link-local even if misconfigured in allowlist.
	if ip, err := netip.ParseAddr(host); err == nil {
		if err := g.checkIP(ip); err != nil {
			return nil, err
		}
	}

	allowed := false
	hostPort := strings.ToLower(u.Host)
	for _, h := range allowedHosts {
		hl := strings.ToLower(strings.TrimSpace(h))
		if hl == host || hl == hostPort {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, fmt.Errorf("%w: host %q not in allowlist", ErrEgressBlocked, u.Host)
	}
	return u, nil
}

func (g *EgressGuard) checkIP(addr netip.Addr) error {
	addr = addr.Unmap()
	for _, p := range blockedMetadataPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("%w: ip %s is in blocked metadata/link-local range", ErrEgressBlocked, addr)
		}
	}
	if addr.IsLoopback() {
		if !g.AllowLoopback {
			return fmt.Errorf("%w: loopback ip %s blocked", ErrEgressBlocked, addr)
		}
		return nil
	}
	if !g.AllowPrivate {
		for _, p := range privatePrefixes {
			if p.Contains(addr) {
				return fmt.Errorf("%w: private ip %s blocked", ErrEgressBlocked, addr)
			}
		}
	}
	return nil
}

// HTTPClient builds an *http.Client whose DialContext re-validates every resolved IP to stop DNS rebinding SSRF.
func (g *EgressGuard) HTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		MaxIdleConns:        512,
		MaxIdleConnsPerHost: 256,
		IdleConnTimeout:     60 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				if err := g.checkIP(ip); err != nil {
					return nil, err
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ipAddr := range ips {
				parsed, ok := netip.AddrFromSlice(ipAddr.IP)
				if !ok {
					return nil, fmt.Errorf("%w: unparseable resolved ip", ErrEgressBlocked)
				}
				if err := g.checkIP(parsed); err != nil {
					return nil, err
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   g.Timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// Do not follow redirects automatically to avoid redirect-based SSRF bypass.
			return http.ErrUseLastResponse
		},
	}
}
