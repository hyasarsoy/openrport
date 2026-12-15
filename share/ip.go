package chshare

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
)

// trustedProxies holds the networks of the reverse proxies whose X-Forwarded-For header is trusted.
var trustedProxies atomic.Pointer[[]*net.IPNet]

// DefaultTrustedProxies are the proxies trusted without configuration: those running on the same host.
var DefaultTrustedProxies = []string{"127.0.0.0/8", "::1/128"}

func init() {
	if err := SetTrustedProxies(DefaultTrustedProxies); err != nil {
		panic(err)
	}
}

// SetTrustedProxies sets the networks of the reverse proxies whose X-Forwarded-For header is trusted.
// Each entry is an IP address or a network in CIDR notation. An empty list trusts no proxy.
func SetTrustedProxies(networks []string) error {
	parsed, err := ParseNetworks(networks)
	if err != nil {
		return err
	}
	trustedProxies.Store(&parsed)
	return nil
}

// ParseNetworks parses a list of IP addresses and networks in CIDR notation. Empty entries are skipped.
func ParseNetworks(networks []string) ([]*net.IPNet, error) {
	parsed := make([]*net.IPNet, 0, len(networks))
	for _, n := range networks {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if ip := net.ParseIP(n); ip != nil {
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			parsed = append(parsed, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, ipNet, err := net.ParseCIDR(n)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address or a network in CIDR notation", n)
		}
		parsed = append(parsed, ipNet)
	}
	return parsed, nil
}

// NetworksContain reports whether one of the networks contains the IP address.
func NetworksContain(networks []*net.IPNet, ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range networks {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func isTrustedProxy(ip net.IP) bool {
	networks := trustedProxies.Load()
	return networks != nil && NetworksContain(*networks, ip)
}

// RemoteIP returns the IP address of the peer that sent the request.
//
// The X-Forwarded-For header is set by the sender and can hold anything. It is only used, if the request comes
// directly from a trusted proxy, see SetTrustedProxies. Then the right most address that is not a trusted proxy
// itself is returned, which is the address the outermost trusted proxy has seen.
func RemoteIP(r *http.Request) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		peer = host
	}

	peerIP := net.ParseIP(peer)
	if !isTrustedProxy(peerIP) {
		return peer
	}

	forwarded := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(forwarded) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(forwarded[i]))
		if ip == nil {
			// an invalid entry ends the chain that can be trusted
			break
		}
		if !isTrustedProxy(ip) {
			return ip.String()
		}
		peerIP = ip
	}

	return peerIP.String()
}
