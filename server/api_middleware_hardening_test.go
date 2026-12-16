package chserver

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openrport/openrport/server/chconfig"
	chshare "github.com/openrport/openrport/share"
	"github.com/openrport/openrport/share/logger"
)

func newHardeningTestListener(t *testing.T, allowed []string, pairingEnabled bool) *APIListener {
	t.Helper()
	networks, err := chshare.ParseNetworks(allowed)
	require.NoError(t, err)
	config := &chconfig.Config{}
	config.API.AllowedNetworksParsed = networks
	config.Pairing.Enabled = pairingEnabled
	return &APIListener{
		Logger: logger.NewLogger("hardening-test", logger.LogOutput{File: nil}, logger.LogLevelError),
		Server: &Server{config: config},
	}
}

func TestAllowedNetworksMiddleware(t *testing.T) {
	t.Cleanup(func() { require.NoError(t, chshare.SetTrustedProxies(chshare.DefaultTrustedProxies)) })
	require.NoError(t, chshare.SetTrustedProxies(chshare.DefaultTrustedProxies))

	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	testCases := []struct {
		name       string
		allowed    []string
		pairing    bool
		method     string
		path       string
		remoteAddr string
		forwarded  string
		want       int
	}{
		{name: "no restriction", method: http.MethodGet, path: "/api/v1/login", remoteAddr: "203.0.113.7:1", want: http.StatusOK},
		{name: "allowed network", allowed: []string{"198.51.100.0/24"}, method: http.MethodGet, path: "/api/v1/login", remoteAddr: "198.51.100.9:1", want: http.StatusOK},
		{name: "allowed address", allowed: []string{"198.51.100.9"}, method: http.MethodGet, path: "/", remoteAddr: "198.51.100.9:1", want: http.StatusOK},
		{name: "other network", allowed: []string{"198.51.100.0/24"}, method: http.MethodGet, path: "/api/v1/login", remoteAddr: "203.0.113.7:1", want: http.StatusForbidden},
		{name: "user interface from other network", allowed: []string{"198.51.100.0/24"}, method: http.MethodGet, path: "/", remoteAddr: "203.0.113.7:1", want: http.StatusForbidden},
		{name: "forged header", allowed: []string{"198.51.100.0/24"}, method: http.MethodGet, path: "/api/v1/login", remoteAddr: "203.0.113.7:1", forwarded: "198.51.100.9", want: http.StatusForbidden},
		{name: "behind a trusted proxy", allowed: []string{"198.51.100.0/24"}, method: http.MethodGet, path: "/api/v1/login", remoteAddr: "127.0.0.1:1", forwarded: "198.51.100.9", want: http.StatusOK},
		{name: "installer of the pairing service", allowed: []string{"198.51.100.0/24"}, pairing: true, method: http.MethodGet, path: "/pairing/abcDEF123456", remoteAddr: "203.0.113.7:1", want: http.StatusOK},
		{name: "client archive of the pairing service", allowed: []string{"198.51.100.0/24"}, pairing: true, method: http.MethodGet, path: "/pairing/download/rport_1.0.0_linux_x86_64.tar.gz", remoteAddr: "203.0.113.7:1", want: http.StatusOK},
		{name: "deposit of the pairing service", allowed: []string{"198.51.100.0/24"}, pairing: true, method: http.MethodPost, path: "/pairing/", remoteAddr: "203.0.113.7:1", want: http.StatusForbidden},
		{name: "pairing path with pairing disabled", allowed: []string{"198.51.100.0/24"}, method: http.MethodGet, path: "/pairing/abcDEF123456", remoteAddr: "203.0.113.7:1", want: http.StatusForbidden},
		{name: "pairing path traversal", allowed: []string{"198.51.100.0/24"}, pairing: true, method: http.MethodGet, path: "/pairing/../api/v1/me", remoteAddr: "203.0.113.7:1", want: http.StatusForbidden},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			al := newHardeningTestListener(t, tc.allowed, tc.pairing)
			req := httptest.NewRequest(tc.method, "https://rport.example.com/", nil)
			req.URL.Path = tc.path
			req.RemoteAddr = tc.remoteAddr
			if tc.forwarded != "" {
				req.Header.Set("X-Forwarded-For", tc.forwarded)
			}
			w := httptest.NewRecorder()

			al.allowedNetworksMiddleware(ok).ServeHTTP(w, req)

			assert.Equal(t, tc.want, w.Code)
		})
	}
}

func TestSecurityHeadersMiddleware(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	testCases := []struct {
		name     string
		hsts     bool
		tls      bool
		wantHSTS string
	}{
		{name: "default"},
		{name: "hsts over tls", hsts: true, tls: true, wantHSTS: "max-age=31536000"},
		{name: "hsts without tls", hsts: true},
		{name: "tls without hsts", tls: true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			al := newHardeningTestListener(t, nil, false)
			al.config.API.StrictTransportSecurity = tc.hsts
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.tls {
				req.TLS = &tls.ConnectionState{}
			}
			w := httptest.NewRecorder()

			al.securityHeadersMiddleware(ok).ServeHTTP(w, req)

			assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
			assert.Equal(t, "SAMEORIGIN", w.Header().Get("X-Frame-Options"))
			assert.Equal(t, "same-origin", w.Header().Get("Referrer-Policy"))
			assert.Equal(t, tc.wantHSTS, w.Header().Get("Strict-Transport-Security"))
		})
	}
}
