package chserver

import (
	"net"
	"net/http"
	"strings"

	"github.com/openrport/openrport/server/pairing"
	chshare "github.com/openrport/openrport/share"
)

// securityHeadersMiddleware sets headers that harden the API and the user interface in the browser.
func (al *APIListener) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Referrer-Policy", "same-origin")
		if al.config.API.StrictTransportSecurity && r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// allowedNetworksMiddleware rejects requests from outside of api.allowed_networks.
// The installer of the pairing service stays reachable, because it is fetched by the machines to be paired.
// It is protected by its single-use code.
func (al *APIListener) allowedNetworksMiddleware(next http.Handler) http.Handler {
	networks := al.config.API.AllowedNetworksParsed
	if len(networks) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if al.config.Pairing.Enabled && isPairingRedeemRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		ip := chshare.RemoteIP(r)
		if !chshare.NetworksContain(networks, net.ParseIP(ip)) {
			al.Infof("request to %s from %s rejected: not in api.allowed_networks", r.URL.Path, ip)
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isPairingRedeemRequest reports whether a request fetches an installer or a client archive of the pairing service.
func isPairingRedeemRequest(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	rest, ok := strings.CutPrefix(r.URL.Path, pairing.RoutePrefix+"/")
	return ok && rest != "" && !strings.Contains(rest, "..")
}
