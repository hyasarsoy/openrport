package chserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openrport/openrport/server/chconfig"
	"github.com/openrport/openrport/server/clientsauth"
	"github.com/openrport/openrport/server/pairing"
	"github.com/openrport/openrport/server/routes"
	"github.com/openrport/openrport/share/security"
)

const pairingTestFingerprint = "36:98:56:12:f3:dc:e5:8d:ac:96:48:23:b6:f0:42:15"

func newPairingTestListener(t *testing.T, requireAuth bool) *APIListener {
	t.Helper()

	cfg := pairing.Config{
		Enabled:        true,
		URL:            "https://rport.example.com",
		RequireAuth:    requireAuth,
		SingleUseCodes: true,
		DownloadsDir:   t.TempDir(),
	}
	require.NoError(t, cfg.ParseAndValidate(t.TempDir()))
	require.NoError(t, os.WriteFile(filepath.Join(cfg.DownloadsDir, "rport_1.0.0_linux_x86_64.tar.gz"), []byte("archive"), 0600))

	return &APIListener{
		Server: &Server{
			config: &chconfig.Config{
				Server: chconfig.ServerConfig{
					URL: []string{"https://rport.example.com:8080"},
				},
				Pairing: cfg,
			},
			clientAuthProvider: clientsauth.NewSingleProvider("client1", "secret-password"),
		},
		Logger:         testLog,
		fingerprint:    pairingTestFingerprint,
		bannedIPs:      security.NewMaxBadAttemptsBanList(2, time.Hour, testLog),
		pairingService: pairing.NewService(cfg, routes.AllRoutesPrefix),
	}
}

func postPairing(al *APIListener, contentType, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/pairing", strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	req.RemoteAddr = "192.0.2.10:1234"
	w := httptest.NewRecorder()
	al.handlePostPairing(w, req)
	return w
}

func getPairingInstaller(al *APIListener, code, userAgent string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/pairing/"+code, nil)
	req = mux.SetURLVars(req, map[string]string{routes.ParamPairingCode: code})
	req.Header.Set("User-Agent", userAgent)
	req.RemoteAddr = "192.0.2.20:1234"
	w := httptest.NewRecorder()
	al.handleGetPairingInstaller(w, req)
	return w
}

func TestHandlePostPairing(t *testing.T) {
	testCases := []struct {
		name        string
		contentType string
		body        string
		wantStatus  int
	}{
		{name: "json", contentType: "application/json", body: `{"client_id":"client1","password":"secret-password"}`, wantStatus: http.StatusOK},
		{name: "form", contentType: "application/x-www-form-urlencoded", body: "client_id=client1&password=secret-password", wantStatus: http.StatusOK},
		{name: "wrong password", contentType: "application/json", body: `{"client_id":"client1","password":"wrong"}`, wantStatus: http.StatusForbidden},
		{name: "unknown client", contentType: "application/json", body: `{"client_id":"other","password":"secret-password"}`, wantStatus: http.StatusForbidden},
		{name: "missing password", contentType: "application/json", body: `{"client_id":"client1"}`, wantStatus: http.StatusBadRequest},
		{name: "multi line password", contentType: "application/json", body: `{"client_id":"client1","password":"a\nb"}`, wantStatus: http.StatusBadRequest},
		{name: "invalid json", contentType: "application/json", body: `{`, wantStatus: http.StatusBadRequest},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			al := newPairingTestListener(t, true)

			w := postPairing(al, tc.contentType, tc.body)

			require.Equal(t, tc.wantStatus, w.Code, w.Body.String())
			if tc.wantStatus != http.StatusOK {
				assert.NotContains(t, w.Body.String(), "pairing_code")
				return
			}
			var resp pairing.Response
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Len(t, resp.PairingCode, pairing.CodeLength)
			assert.Contains(t, resp.Installers.Linux, "https://rport.example.com/api/v1/pairing/"+resp.PairingCode)
			assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		})
	}
}

func TestPairingIgnoresConnectURLAndFingerprintOfRequest(t *testing.T) {
	al := newPairingTestListener(t, true)

	w := postPairing(al, "application/json",
		`{"connect_url":"https://attacker.example.net","fingerprint":"00:11","client_id":"client1","password":"secret-password"}`)
	require.Equal(t, http.StatusOK, w.Code)
	var resp pairing.Response
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))

	w = getPairingInstaller(al, resp.PairingCode, "curl/8.5.0")
	require.Equal(t, http.StatusOK, w.Code)
	script := w.Body.String()
	assert.NotContains(t, script, "attacker.example.net")
	assert.Contains(t, script, `server = "https://rport.example.com:8080"`)
	assert.Contains(t, script, `fingerprint = "`+pairingTestFingerprint+`"`)
	assert.Contains(t, script, `auth = "client1:secret-password"`)
	assert.Contains(t, script, "rport_1.0.0_linux_x86_64.tar.gz")
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	assert.Contains(t, w.Header().Get("Content-Disposition"), "rport-installer.sh")
}

func TestPairingCodeIsSingleUse(t *testing.T) {
	al := newPairingTestListener(t, true)

	w := postPairing(al, "application/json", `{"client_id":"client1","password":"secret-password"}`)
	require.Equal(t, http.StatusOK, w.Code)
	var resp pairing.Response
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))

	w = getPairingInstaller(al, resp.PairingCode, "WindowsPowerShell/5.1")
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Header().Get("Content-Disposition"), "rport-installer.ps1")

	w = getPairingInstaller(al, resp.PairingCode, "curl/8.5.0")
	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.NotContains(t, w.Body.String(), "secret-password")
}

func TestPairingWrongCodesGetBanned(t *testing.T) {
	al := newPairingTestListener(t, true)

	for _, code := range []string{"aaaaaaaaaaaa", "short"} {
		w := getPairingInstaller(al, code, "curl/8.5.0")
		assert.Equal(t, http.StatusNotFound, w.Code)
	}
	assert.True(t, al.bannedIPs.IsBanned("192.0.2.20"))
}

func TestPairingWrongCredentialsGetBannedWithoutAuth(t *testing.T) {
	// with authentication the requester is an administrator and is not penalized for a typo
	al := newPairingTestListener(t, true)
	for i := 0; i < 3; i++ {
		postPairing(al, "application/json", `{"client_id":"client1","password":"wrong"}`)
	}
	assert.False(t, al.bannedIPs.IsBanned("192.0.2.10"))

	// without authentication guessing client credentials must be stopped
	al = newPairingTestListener(t, false)
	for i := 0; i < 2; i++ {
		postPairing(al, "application/json", `{"client_id":"client1","password":"wrong"}`)
	}
	assert.True(t, al.bannedIPs.IsBanned("192.0.2.10"))
}

func TestHandleGetPairingDownload(t *testing.T) {
	al := newPairingTestListener(t, true)
	require.NoError(t, os.WriteFile(filepath.Join(al.config.Pairing.DownloadsDir, "notes.txt"), []byte("private"), 0600))

	get := func(name string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/pairing/download/x", nil)
		req = mux.SetURLVars(req, map[string]string{routes.ParamPairingFile: name})
		w := httptest.NewRecorder()
		al.handleGetPairingDownload(w, req)
		return w
	}

	w := get("rport_1.0.0_linux_x86_64.tar.gz")
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "archive", w.Body.String())

	for _, name := range []string{"notes.txt", "../notes.txt", "rport_9.9.9_linux_x86_64.tar.gz", ""} {
		w := get(name)
		assert.Equal(t, http.StatusNotFound, w.Code, name)
		assert.NotContains(t, w.Body.String(), "private")
	}
}
