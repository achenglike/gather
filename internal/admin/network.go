package admin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"net/url"
)

type network struct {
	lookup func(context.Context, string, string) ([]netip.Addr, error)
	dial   func(context.Context, string, string) (net.Conn, error)
	roots  *x509.CertPool
}

// IsGlobalUnicast also includes private, shared, documentation and some
// transition addresses. Only admit ordinary public space by default.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"), netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2620:4f:8000::/48"),
	netip.MustParsePrefix("3fff::/20"), netip.MustParsePrefix("168.63.129.16/32"),
}
var globalV6 = netip.MustParsePrefix("2000::/3")

func allowed(ip netip.Addr, c Channel) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() {
		return false
	}
	if ip.IsPrivate() {
		// The IPv6 metadata service address falls inside ULA space.
		return ip.String() != "fd00:ec2::254" && c.Trust == "owned" && ip.String() == c.PrivateIP
	}
	if ip.Is6() && !globalV6.Contains(ip) {
		return false
	}
	for _, block := range special {
		if block.Contains(ip) {
			return false
		}
	}
	return true
}

func (n network) connect(ctx context.Context, c Channel) (*tls.Conn, error) {
	canonical, err := normalize(c.Endpoint)
	if err != nil || canonical != c.Endpoint {
		return nil, invalidEndpoint
	}
	u, _ := url.Parse(c.Endpoint)
	host := u.Hostname()
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		// A trailing dot prevents search-domain expansion.
		ips, err = n.lookup(ctx, "ip", host+".")
		if err != nil || len(ips) == 0 {
			return nil, problem{502, "dns_failed"}
		}
	}
	for _, ip := range ips {
		if !allowed(ip, c) {
			return nil, problem{403, "address_forbidden"}
		}
	}
	target := net.JoinHostPort(ips[0].Unmap().String(), u.Port())
	conn, err := n.dial(ctx, "tcp", target)
	if err != nil {
		return nil, problem{502, "connection_failed"}
	}
	secure := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: n.roots, MinVersion: tls.VersionTLS12})
	if err := secure.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, problem{502, "tls_failed"}
	}
	return secure, nil
}
