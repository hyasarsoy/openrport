package chshare

import (
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRemoteIP(t *testing.T) {
	t.Cleanup(func() { require.NoError(t, SetTrustedProxies(DefaultTrustedProxies)) })

	testCases := []struct {
		Name           string
		TrustedProxies []string
		RemoteAddr     string
		XForwardedFor  []string
		ExpectedIP     string
	}{
		{
			Name:       "no header",
			RemoteAddr: "192.168.0.13:1234",
			ExpectedIP: "192.168.0.13",
		},
		{
			Name:          "header of an untrusted peer is ignored",
			RemoteAddr:    "203.0.113.7:1234",
			XForwardedFor: []string{"8.8.8.8"},
			ExpectedIP:    "203.0.113.7",
		},
		{
			Name:           "header of an untrusted private peer is ignored",
			TrustedProxies: []string{},
			RemoteAddr:     "192.168.0.13:1234",
			XForwardedFor:  []string{"8.8.8.8"},
			ExpectedIP:     "192.168.0.13",
		},
		{
			Name:          "proxy on the same host is trusted by default",
			RemoteAddr:    "127.0.0.1:1234",
			XForwardedFor: []string{"8.8.8.8"},
			ExpectedIP:    "8.8.8.8",
		},
		{
			Name:          "ipv6 proxy on the same host is trusted by default",
			RemoteAddr:    "[::1]:1234",
			XForwardedFor: []string{"2001:db8::1"},
			ExpectedIP:    "2001:db8::1",
		},
		{
			Name:          "entries added by the sender are ignored",
			RemoteAddr:    "127.0.0.1:1234",
			XForwardedFor: []string{"1.1.1.1, 8.8.8.8"},
			ExpectedIP:    "8.8.8.8",
		},
		{
			Name:           "chain of trusted proxies",
			TrustedProxies: []string{"10.0.0.0/8", "192.168.0.13"},
			RemoteAddr:     "192.168.0.13:1234",
			XForwardedFor:  []string{"1.1.1.1, 8.8.8.8", "10.1.2.3"},
			ExpectedIP:     "8.8.8.8",
		},
		{
			Name:           "private address behind a trusted proxy",
			TrustedProxies: []string{"192.168.0.13/32"},
			RemoteAddr:     "192.168.0.13:1234",
			XForwardedFor:  []string{"192.168.88.23"},
			ExpectedIP:     "192.168.88.23",
		},
		{
			Name:          "only trusted proxies in the header",
			RemoteAddr:    "127.0.0.1:1234",
			XForwardedFor: []string{"127.0.0.2"},
			ExpectedIP:    "127.0.0.2",
		},
		{
			Name:          "invalid entry ends the chain",
			RemoteAddr:    "127.0.0.1:1234",
			XForwardedFor: []string{"8.8.8.8, garbage"},
			ExpectedIP:    "127.0.0.1",
		},
		{
			Name:          "empty header of a trusted proxy",
			RemoteAddr:    "127.0.0.1:1234",
			XForwardedFor: []string{""},
			ExpectedIP:    "127.0.0.1",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			proxies := tc.TrustedProxies
			if proxies == nil {
				proxies = DefaultTrustedProxies
			}
			require.NoError(t, SetTrustedProxies(proxies))

			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tc.RemoteAddr
			for _, h := range tc.XForwardedFor {
				req.Header.Add("X-Forwarded-For", h)
			}

			assert.Equal(t, tc.ExpectedIP, RemoteIP(req))
		})
	}
}

func TestSetTrustedProxiesInvalid(t *testing.T) {
	t.Cleanup(func() { require.NoError(t, SetTrustedProxies(DefaultTrustedProxies)) })

	assert.Error(t, SetTrustedProxies([]string{"10.0.0.0/8", "not-an-ip"}))
	assert.NoError(t, SetTrustedProxies([]string{" 10.0.0.0/8 ", "", "::1"}))
}
