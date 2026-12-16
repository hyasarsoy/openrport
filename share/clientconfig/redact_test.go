package clientconfig

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openrport/openrport/share/models"
)

func TestRedacted(t *testing.T) {
	proxyURL, err := url.Parse("http://proxyuser:proxypass@proxy.example.com:3128")
	require.NoError(t, err)

	c := &Config{
		Client: ClientConfig{
			Auth:     "client-1:secret-password",
			AuthUser: "client-1",
			AuthPass: "secret-password",
			Proxy:    "http://proxyuser:proxypass@proxy.example.com:3128",
			ProxyURL: proxyURL,
			Server:   "rport.example.com:8080",
			Tunnels:  []*models.Remote{{AuthUser: "web", AuthPassword: "tunnel-pass"}, nil},
		},
		Connection: ConnectionConfig{
			HeadersRaw:  []string{"Authorization: Basic c2VjcmV0", "User-Agent: test", "cookie: sid=secret"},
			HTTPHeaders: http.Header{"Authorization": {"Basic c2VjcmV0"}, "User-Agent": {"test"}},
		},
	}

	r := c.Redacted()

	assert.Equal(t, "client-1:"+RedactedValue, r.Client.Auth)
	assert.Equal(t, "client-1", r.Client.AuthUser)
	assert.Equal(t, RedactedValue, r.Client.AuthPass)
	assert.NotContains(t, r.Client.Proxy, "proxypass")
	assert.Contains(t, r.Client.Proxy, "proxyuser")
	assert.Contains(t, r.Client.Proxy, "proxy.example.com:3128")
	p, _ := r.Client.ProxyURL.User.Password()
	assert.Equal(t, RedactedValue, p)
	assert.Equal(t, "rport.example.com:8080", r.Client.Server)
	require.Len(t, r.Client.Tunnels, 2)
	assert.Equal(t, RedactedValue, r.Client.Tunnels[0].AuthPassword)
	assert.Equal(t, "web", r.Client.Tunnels[0].AuthUser)
	assert.Nil(t, r.Client.Tunnels[1])
	assert.Equal(t, []string{"Authorization: " + RedactedValue, "User-Agent: test", "cookie: " + RedactedValue}, r.Connection.HeadersRaw)
	assert.Equal(t, []string{RedactedValue}, r.Connection.HTTPHeaders["Authorization"])
	assert.Equal(t, []string{"test"}, r.Connection.HTTPHeaders["User-Agent"])

	// the original is unchanged
	assert.Equal(t, "client-1:secret-password", c.Client.Auth)
	assert.Equal(t, "secret-password", c.Client.AuthPass)
	assert.Equal(t, "tunnel-pass", c.Client.Tunnels[0].AuthPassword)
	assert.Equal(t, "Authorization: Basic c2VjcmV0", c.Connection.HeadersRaw[0])
	assert.Equal(t, []string{"Basic c2VjcmV0"}, c.Connection.HTTPHeaders["Authorization"])
	orig, _ := c.Client.ProxyURL.User.Password()
	assert.Equal(t, "proxypass", orig)
}

func TestRedactedEdgeCases(t *testing.T) {
	var nilConfig *Config
	assert.Nil(t, nilConfig.Redacted())

	r := (&Config{Client: ClientConfig{Auth: "no-colon", Proxy: "http://proxy.example.com"}}).Redacted()
	assert.Equal(t, RedactedValue, r.Client.Auth)
	assert.Equal(t, "http://proxy.example.com", r.Client.Proxy)
	assert.Equal(t, "", r.Client.AuthPass)

	r = (&Config{Client: ClientConfig{Proxy: "://bad url with user:pass@host"}}).Redacted()
	assert.Equal(t, RedactedValue, r.Client.Proxy)
}
