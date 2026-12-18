// Test-only overlay for the command integration test. Never built into Gather.
package admin

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
	"os"
)

func defaultNetwork() network {
	roots := x509.NewCertPool()
	der, err := os.ReadFile(os.Getenv("FIXTURE_CERT"))
	if err != nil {
		panic("missing test certificate")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic("invalid test certificate")
	}
	roots.AddCert(cert)
	return network{
		roots: roots,
		lookup: func(_ context.Context, _, host string) ([]netip.Addr, error) {
			if host != "example.com." {
				panic("unexpected test host")
			}
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		},
		dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr != "8.8.8.8:443" {
				panic("unexpected test address")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", os.Getenv("FIXTURE_PORT")))
		},
	}
}
