package admin

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var invalidEndpoint = problem{400, "invalid_endpoint"}

func normalize(raw string) (string, error) {
	if len(raw) > 2048 || strings.ContainsAny(raw, "?#\\") {
		return "", invalidEndpoint
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || strings.HasSuffix(u.Host, ":") {
		return "", invalidEndpoint
	}
	host := strings.ToLower(u.Hostname())
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" || strings.HasPrefix(u.Host, "[") != addr.Is6() {
			return "", invalidEndpoint
		}
		host = addr.Unmap().String()
	} else if strings.ContainsAny(u.Host, "[]") || !validDNS(host) {
		return "", invalidEndpoint
	}
	port := 443
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return "", invalidEndpoint
		}
	}
	escaped := u.EscapedPath()
	// If URL parsing rebuilt an ambiguous escape sequence, we cannot
	// guarantee that the upstream would see the path the user approved.
	if strings.Contains(u.RawPath, "%") && u.RawPath != escaped {
		return "", invalidEndpoint
	}
	// A literal percent after decoding would be ambiguous for a second decoder.
	parts := strings.Split(escaped, "/")
	for i, p := range parts {
		v, err := url.PathUnescape(p)
		if err != nil || !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 ||
			strings.ContainsAny(v, "/\\%?#") || v == "." || v == ".." || i > 0 && i < len(parts)-1 && v == "" {
			return "", invalidEndpoint
		}
	}
	// Keep escaped reserved characters distinct for both endpoint identity
	// and the HTTP request target (for example, /p%3Aq versus /p:q).
	result := url.URL{
		Scheme:  "https",
		Host:    net.JoinHostPort(host, strconv.Itoa(port)),
		Path:    strings.TrimSuffix(u.Path, "/"),
		RawPath: strings.TrimSuffix(escaped, "/"),
	}
	if len(result.String()) > 2048 {
		return "", invalidEndpoint
	}
	return result.String(), nil
}

func validDNS(name string) bool {
	if len(name) > 253 || strings.Trim(name, "0123456789.") == "" {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func directoryURL(endpoint string) string { return apiURL(endpoint, "models") }

func apiURL(endpoint, route string) string {
	// normalize has already validated every escaped segment.
	last, _ := url.PathUnescape(endpoint[strings.LastIndexByte(endpoint, '/')+1:])
	if last != "v1" {
		endpoint += "/v1"
	}
	return endpoint + "/" + route
}
