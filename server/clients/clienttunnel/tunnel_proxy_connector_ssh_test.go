package clienttunnel

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openrport/openrport/share/logger"
)

const testPrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\r\nYWJj\r\n-----END OPENSSH PRIVATE KEY-----"

type sshCredentialProviderMock struct {
	listErr     error
	getErr      error
	credentials map[int]*SSHCredential
	gotClientID string
	getCalls    int
	authErr     error
	authCalls   int
}

func (m *sshCredentialProviderMock) AuthorizeSSHTerminal(_ *http.Request, clientID string) (string, error) {
	m.authCalls++
	m.gotClientID = clientID
	return "user-1", m.authErr
}

func (m *sshCredentialProviderMock) ListSSHCredentials(_ *http.Request, clientID string) ([]SSHCredentialRef, error) {
	m.gotClientID = clientID
	if m.listErr != nil {
		return nil, m.listErr
	}
	refs := []SSHCredentialRef{}
	for _, c := range m.credentials {
		refs = append(refs, c.SSHCredentialRef)
	}
	return refs, nil
}

func (m *sshCredentialProviderMock) GetSSHCredential(_ *http.Request, clientID string, id int) (*SSHCredential, error) {
	m.getCalls++
	m.gotClientID = clientID
	if m.getErr != nil {
		return nil, m.getErr
	}
	c, ok := m.credentials[id]
	if !ok {
		return nil, ErrSSHCredentialNotFound
	}
	return c, nil
}

func newTestSSHConnector(provider SSHCredentialProvider) (*TunnelProxyConnectorSSH, http.Handler) {
	config := &InternalTunnelProxyConfig{GuacdAddress: "127.0.0.1:4822"}
	if provider != nil {
		config.SSHCredentials = provider
	}
	tp := &InternalTunnelProxy{
		Config:     config,
		ClientID:   "client-1",
		TunnelHost: "127.0.0.1",
		TunnelPort: "20001",
		Logger:     logger.NewLogger("ssh-test", logger.LogOutput{File: os.Stdout}, logger.LogLevelError),
	}
	tc := NewTunnelConnectorSSH(tp)
	return tc, tc.InitRouter(mux.NewRouter())
}

func postForm(handler http.Handler, origin string, values url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "https://rport.example.com:20001/createToken", strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

func onlyToken(t *testing.T, tc *TunnelProxyConnectorSSH) *sshToken {
	t.Helper()
	require.Len(t, tc.tokenStore.tokens, 1)
	for _, token := range tc.tokenStore.tokens {
		return token
	}
	return nil
}

func TestSSHUsernameFromVaultKey(t *testing.T) {
	testCases := []struct {
		key      string
		username string
		ok       bool
	}{
		{key: "ssh:root", username: "root", ok: true},
		{key: "ssh: deploy ", username: "deploy", ok: true},
		{key: "ssh:", ok: false},
		{key: "ssh:two words", ok: false},
		{key: "root", ok: false},
		{key: "SSH:root", ok: false},
	}
	for _, tc := range testCases {
		username, ok := SSHUsernameFromVaultKey(tc.key)
		assert.Equal(t, tc.ok, ok, tc.key)
		assert.Equal(t, tc.username, username, tc.key)
	}
}

func TestNewSSHCredential(t *testing.T) {
	password := NewSSHCredential(SSHCredentialRef{ID: 1, Username: "root"}, "s3cret-----BEGIN")
	assert.Equal(t, "s3cret-----BEGIN", password.Password)
	assert.Empty(t, password.PrivateKey)

	key := NewSSHCredential(SSHCredentialRef{ID: 2, Username: "root"}, "\n"+testPrivateKey+"\n\n")
	assert.Empty(t, key.Password)
	assert.Equal(t, "-----BEGIN OPENSSH PRIVATE KEY-----\nYWJj\n-----END OPENSSH PRIVATE KEY-----\n", key.PrivateKey)
}

func TestSSHTokenStore(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store := newSSHTokenStore()
	store.now = func() time.Time { return now }

	store.Add("a", &sshToken{username: "a"})
	store.Add("b", &sshToken{username: "b"})

	assert.Equal(t, "a", store.Take("a").username)
	assert.Nil(t, store.Take("a"), "a token can be used once only")
	assert.Nil(t, store.Take("unknown"))

	now = now.Add(sshTokenTTL + time.Second)
	assert.Nil(t, store.Take("b"), "an expired token is rejected")
	assert.Empty(t, store.tokens)
}

func TestSSHIndex(t *testing.T) {
	testCases := []struct {
		name        string
		provider    *sshCredentialProviderMock
		contains    []string
		notContains []string
	}{
		{
			name:        "no provider",
			contains:    []string{`name="username"`, "passed through and not stored"},
			notContains: []string{`name="credential"`, "Sign in"},
		},
		{
			name: "stored credentials",
			provider: &sshCredentialProviderMock{credentials: map[int]*SSHCredential{
				7: {SSHCredentialRef: SSHCredentialRef{ID: 7, Username: "ro<ot", Global: true}, Password: "top-secret"},
			}},
			contains:    []string{`name="credential"`, `<option value="7">ro&lt;ot (all clients)</option>`},
			notContains: []string{"top-secret", "ro<ot"},
		},
		{
			name:        "not signed in",
			provider:    &sshCredentialProviderMock{listErr: ErrSSHCredentialsNotAuthenticated},
			contains:    []string{"Sign in to the rport user interface"},
			notContains: []string{`name="credential"`},
		},
		{
			name:        "vault locked",
			provider:    &sshCredentialProviderMock{listErr: ErrSSHCredentialsVaultLocked},
			contains:    []string{"The vault is locked"},
			notContains: []string{`name="credential"`},
		},
		{
			name:        "no entries",
			provider:    &sshCredentialProviderMock{},
			contains:    []string{"ssh:&lt;username&gt;"},
			notContains: []string{`name="credential"`},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var provider SSHCredentialProvider
			if tc.provider != nil {
				provider = tc.provider
			}
			_, handler := newTestSSHConnector(provider)

			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://rport.example.com:20001/?username=bob", nil))

			require.Equal(t, http.StatusOK, w.Code)
			body := w.Body.String()
			assert.Contains(t, body, `value="bob"`)
			for _, s := range tc.contains {
				assert.Contains(t, body, s)
			}
			for _, s := range tc.notContains {
				assert.NotContains(t, body, s)
			}
			if tc.provider != nil {
				assert.Equal(t, "client-1", tc.provider.gotClientID)
			}
		})
	}
}

func TestSSHIndexWithoutGuacd(t *testing.T) {
	tc, handler := newTestSSHConnector(nil)
	tc.tunnelProxy.Config.GuacdAddress = ""

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://rport.example.com:20001/", nil))

	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "No guacd configured")
}

func TestSSHTunnelStarterManual(t *testing.T) {
	tc, handler := newTestSSHConnector(nil)

	w := postForm(handler, "https://rport.example.com:20001", url.Values{
		"username": {"bob"}, "password": {"pa55"}, "width": {"1600"}, "height": {"900"},
	})

	require.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	assert.Contains(t, body, "/js/guacamole-common.min.js")
	assert.NotContains(t, body, "pa55")
	assert.NotContains(t, body, "cdn.")

	token := onlyToken(t, tc)
	assert.Equal(t, "bob", token.username)
	assert.Equal(t, "pa55", token.password)

	config := newSSHGuacConfig("127.0.0.1", "20001", token)
	assert.Equal(t, "ssh", config.Protocol)
	assert.Equal(t, "127.0.0.1", config.Parameters["hostname"])
	assert.Equal(t, "20001", config.Parameters["port"])
	assert.Equal(t, "bob", config.Parameters["username"])
	assert.Equal(t, "pa55", config.Parameters["password"])
	assert.NotContains(t, config.Parameters, "private-key")
	assert.Equal(t, "12", config.Parameters["font-size"])
	assert.Equal(t, 1600, config.OptimalScreenWidth)
	assert.Equal(t, 900, config.OptimalScreenHeight)
}

func TestSSHTunnelStarterManualPrivateKey(t *testing.T) {
	tc, handler := newTestSSHConnector(nil)

	w := postForm(handler, "", url.Values{
		"username": {"bob"}, "private-key": {testPrivateKey}, "passphrase": {"phrase"}, "width": {"1"}, "font-size": {"16"},
	})

	require.Equal(t, http.StatusOK, w.Code)
	assert.NotContains(t, w.Body.String(), "YWJj")

	config := newSSHGuacConfig("127.0.0.1", "20001", onlyToken(t, tc))
	assert.Equal(t, "-----BEGIN OPENSSH PRIVATE KEY-----\nYWJj\n-----END OPENSSH PRIVATE KEY-----\n", config.Parameters["private-key"])
	assert.Equal(t, "phrase", config.Parameters["passphrase"])
	assert.NotContains(t, config.Parameters, "password")
	assert.Equal(t, "16", config.Parameters["font-size"])
	assert.Equal(t, sshDefaultWidth, config.OptimalScreenWidth, "an invalid width falls back to the default")
}

func TestSSHTunnelStarterRequiresUsername(t *testing.T) {
	tc, handler := newTestSSHConnector(nil)

	w := postForm(handler, "", url.Values{"password": {"pa55"}})

	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "A username is required.")
	assert.NotContains(t, w.Body.String(), "pa55")
	assert.Empty(t, tc.tokenStore.tokens)
}

func TestSSHTunnelStarterGetIsNotAllowed(t *testing.T) {
	tc, handler := newTestSSHConnector(nil)

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://rport.example.com:20001/createToken?username=bob&password=x", nil))

	assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
	assert.Empty(t, tc.tokenStore.tokens)
}

func TestSSHTunnelStarterStoredCredential(t *testing.T) {
	provider := &sshCredentialProviderMock{credentials: map[int]*SSHCredential{
		7: NewSSHCredential(SSHCredentialRef{ID: 7, Username: "root"}, "top-secret"),
		8: NewSSHCredential(SSHCredentialRef{ID: 8, Username: "deploy"}, testPrivateKey),
	}}

	t.Run("password", func(t *testing.T) {
		tc, handler := newTestSSHConnector(provider)

		// the manual values of the form must not win over the stored credential
		w := postForm(handler, "https://rport.example.com:20001", url.Values{"credential": {"7"}, "username": {"mallory"}, "password": {"x"}})

		require.Equal(t, http.StatusOK, w.Code)
		assert.NotContains(t, w.Body.String(), "top-secret")
		token := onlyToken(t, tc)
		assert.Equal(t, "root", token.username)
		assert.Equal(t, "top-secret", token.password)
		assert.Empty(t, token.privateKey)
		assert.Equal(t, "client-1", provider.gotClientID)
	})

	t.Run("private key", func(t *testing.T) {
		tc, handler := newTestSSHConnector(provider)

		w := postForm(handler, "", url.Values{"credential": {"8"}})

		require.Equal(t, http.StatusOK, w.Code)
		assert.NotContains(t, w.Body.String(), "YWJj")
		token := onlyToken(t, tc)
		assert.Equal(t, "deploy", token.username)
		assert.Empty(t, token.password)
		assert.True(t, strings.HasPrefix(token.privateKey, "-----BEGIN OPENSSH PRIVATE KEY-----\n"))
	})
}

func TestSSHTunnelStarterStoredCredentialRejected(t *testing.T) {
	testCases := []struct {
		name         string
		origin       string
		credential   string
		getErr       error
		noProvider   bool
		wantMessage  string
		wantGetCalls int
		wantStatus   int
	}{
		{name: "other origin", origin: "https://evil.example.com", credential: "7", wantMessage: "from this page only", wantStatus: http.StatusForbidden},
		{name: "other port of the same host", origin: "https://rport.example.com", credential: "7", wantMessage: "from this page only", wantStatus: http.StatusForbidden},
		{name: "invalid id", credential: "7 OR 1", wantMessage: "Invalid stored credential."},
		{name: "unknown id", credential: "9", wantMessage: "does not exist for this client", wantGetCalls: 1},
		{name: "not signed in", credential: "7", getErr: ErrSSHCredentialsNotAuthenticated, wantMessage: "Sign in to the rport user interface", wantGetCalls: 1},
		{name: "forbidden", credential: "7", getErr: ErrSSHCredentialsForbidden, wantMessage: "not allowed to use this stored credential", wantGetCalls: 1},
		{name: "vault locked", credential: "7", getErr: ErrSSHCredentialsVaultLocked, wantMessage: "The vault is locked", wantGetCalls: 1},
		{name: "no provider", credential: "7", noProvider: true, wantMessage: "Stored credentials are not available."},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := &sshCredentialProviderMock{getErr: tc.getErr, credentials: map[int]*SSHCredential{
				7: NewSSHCredential(SSHCredentialRef{ID: 7, Username: "root"}, "top-secret"),
			}}
			var p SSHCredentialProvider = provider
			if tc.noProvider {
				p = nil
			}
			connector, handler := newTestSSHConnector(p)

			w := postForm(handler, tc.origin, url.Values{"credential": {tc.credential}, "username": {"bob"}, "password": {"manual"}})

			wantStatus := tc.wantStatus
			if wantStatus == 0 {
				wantStatus = http.StatusOK
			}
			require.Equal(t, wantStatus, w.Code)
			body := w.Body.String()
			assert.Contains(t, body, tc.wantMessage)
			assert.NotContains(t, body, "top-secret")
			assert.NotContains(t, body, "websocket-tunnel")
			assert.Empty(t, connector.tokenStore.tokens, "no connection must be prepared")
			assert.Equal(t, tc.wantGetCalls, provider.getCalls)
		})
	}
}

func TestSSHConnectRejectsUnknownToken(t *testing.T) {
	tc, _ := newTestSSHConnector(nil)

	req := httptest.NewRequest(http.MethodGet, "https://rport.example.com:20001/websocket-tunnel?token=unknown", nil)
	require.NoError(t, req.ParseForm())

	tunnel, err := tc.connectToGuacamole(req)
	assert.Nil(t, tunnel)
	assert.EqualError(t, err, "unknown or expired token")
}

func TestGuacamoleCommonJSIsServedLocally(t *testing.T) {
	_, handler := newTestSSHConnector(nil)

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://rport.example.com:20001/js/guacamole-common.min.js", nil))

	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Header().Get("Content-Type"), "javascript")
	assert.Contains(t, w.Body.String(), "Guacamole.WebSocketTunnel")
	assert.NotContains(t, w.Body.String(), "module.exports")
	assert.NotContains(t, guacStartTunnelHTML, "cdn.jsdelivr.net")
}

func TestNewTunnelProxyConnectorSSH(t *testing.T) {
	scheme := "ssh"
	tp := &InternalTunnelProxy{Tunnel: &Tunnel{}, Config: &InternalTunnelProxyConfig{}}
	tp.Tunnel.Remote.Scheme = &scheme

	assert.IsType(t, &TunnelProxyConnectorSSH{}, NewTunnelProxyConnector(tp))
}

func newTestSSHConnectorWithLogin(provider SSHCredentialProvider) (*TunnelProxyConnectorSSH, http.Handler) {
	tc, _ := newTestSSHConnector(provider)
	tc.tunnelProxy.Config.SSHTerminalRequireLogin = true
	return tc, tc.InitRouter(mux.NewRouter())
}

func TestSSHTerminalRequiresLogin(t *testing.T) {
	testCases := []struct {
		name       string
		provider   *sshCredentialProviderMock
		wantStatus int
		wantBody   string
	}{
		{name: "signed in", provider: &sshCredentialProviderMock{}, wantStatus: http.StatusOK, wantBody: "SSH Terminal"},
		{name: "not signed in", provider: &sshCredentialProviderMock{authErr: ErrSSHCredentialsNotAuthenticated}, wantStatus: http.StatusUnauthorized, wantBody: "Sign in"},
		{name: "no access to the client", provider: &sshCredentialProviderMock{authErr: ErrSSHTerminalForbidden}, wantStatus: http.StatusForbidden, wantBody: "not allowed"},
		{name: "login cannot be checked", provider: &sshCredentialProviderMock{authErr: assert.AnError}, wantStatus: http.StatusInternalServerError},
		{name: "no provider", wantStatus: http.StatusForbidden},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var provider SSHCredentialProvider
			if tc.provider != nil {
				provider = tc.provider
			}
			connector, handler := newTestSSHConnectorWithLogin(provider)

			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://rport.example.com:20001/", nil))
			assert.Equal(t, tc.wantStatus, w.Code)
			assert.Contains(t, w.Body.String(), tc.wantBody)
			assert.Equal(t, "DENY", w.Header().Get("X-Frame-Options"))

			w = postForm(handler, "https://rport.example.com:20001", url.Values{"username": {"root"}, "password": {"secret"}})
			assert.Equal(t, tc.wantStatus, w.Code)
			if tc.wantStatus == http.StatusOK {
				assert.Len(t, connector.tokenStore.tokens, 1)
				assert.Equal(t, "client-1", tc.provider.gotClientID)
			} else {
				assert.Empty(t, connector.tokenStore.tokens)
				assert.NotContains(t, w.Body.String(), "websocket-tunnel")
			}
		})
	}
}

func TestSSHTerminalRejectsFormsOfOtherOrigins(t *testing.T) {
	for _, requireLogin := range []bool{false, true} {
		provider := &sshCredentialProviderMock{}
		connector, handler := newTestSSHConnector(provider)
		if requireLogin {
			connector, handler = newTestSSHConnectorWithLogin(provider)
		}

		w := postForm(handler, "https://evil.example.com", url.Values{"username": {"root"}, "password": {"secret"}})

		assert.Equal(t, http.StatusForbidden, w.Code)
		assert.Empty(t, connector.tokenStore.tokens)
		assert.Zero(t, provider.authCalls)
	}
}

func TestSSHTerminalWithoutLoginRequirement(t *testing.T) {
	provider := &sshCredentialProviderMock{authErr: ErrSSHCredentialsNotAuthenticated}
	_, handler := newTestSSHConnector(provider)

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://rport.example.com:20001/", nil))

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Zero(t, provider.authCalls)
}
