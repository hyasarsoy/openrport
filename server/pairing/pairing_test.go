package pairing

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigParseAndValidate(t *testing.T) {
	testCases := []struct {
		name    string
		cfg     Config
		wantErr string
		wantURL string
	}{
		{name: "disabled is not validated", cfg: Config{URL: "ftp://x"}},
		{name: "https", cfg: Config{Enabled: true, URL: "https://rport.example.com/"}, wantURL: "https://rport.example.com"},
		{name: "http on loopback", cfg: Config{Enabled: true, URL: "http://127.0.0.1:3000"}, wantURL: "http://127.0.0.1:3000"},
		{name: "http on localhost", cfg: Config{Enabled: true, URL: "http://localhost:3000"}, wantURL: "http://localhost:3000"},
		{name: "missing url", cfg: Config{Enabled: true}, wantErr: "pairing.url is required"},
		{name: "plain http", cfg: Config{Enabled: true, URL: "http://rport.example.com"}, wantErr: "must use https"},
		{name: "other schema", cfg: Config{Enabled: true, URL: "ftp://rport.example.com"}, wantErr: "schema must be http or https"},
		{name: "credentials in url", cfg: Config{Enabled: true, URL: "https://user:pass@rport.example.com"}, wantErr: "must not contain credentials"},
		{name: "query in url", cfg: Config{Enabled: true, URL: "https://rport.example.com?a=b"}, wantErr: "must not contain credentials"},
		{name: "ttl too short", cfg: Config{Enabled: true, URL: "https://rport.example.com", CodeTTL: time.Second}, wantErr: "pairing.code_ttl must be between"},
		{name: "ttl too long", cfg: Config{Enabled: true, URL: "https://rport.example.com", CodeTTL: 2 * time.Hour}, wantErr: "pairing.code_ttl must be between"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.ParseAndValidate("/var/lib/rport")
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			if tc.cfg.Enabled {
				assert.Equal(t, tc.wantURL, tc.cfg.URL)
				assert.Equal(t, DefaultCodeTTL, tc.cfg.CodeTTL)
				assert.Equal(t, filepath.Join("/var/lib/rport", DefaultDownloadsDir), tc.cfg.DownloadsDir)
			}
		})
	}
}

func TestValidateCredentials(t *testing.T) {
	assert.NoError(t, ValidateCredentials("client1", `pa'ss"w$o\rd äö`))
	assert.Error(t, ValidateCredentials("", "password"))
	assert.Error(t, ValidateCredentials("client1", ""))
	assert.Error(t, ValidateCredentials("client1", "line1\nline2"))
	assert.Error(t, ValidateCredentials("client\r1", "password"))
	assert.Error(t, ValidateCredentials("client1", "nul\x00byte"))
	assert.Error(t, ValidateCredentials("client1", strings.Repeat("a", maxCredentialLength+1)))
}

func newTestService(t *testing.T, singleUse bool) *Service {
	t.Helper()
	cfg := Config{Enabled: true, URL: "https://rport.example.com", SingleUseCodes: singleUse, DownloadsDir: t.TempDir()}
	require.NoError(t, cfg.ParseAndValidate(t.TempDir()))
	return NewService(cfg, "/api/v1")
}

var testDeposit = Deposit{
	ConnectURL:  "https://rport.example.com:8080",
	Fingerprint: "36:98:56:12:f3:dc:e5:8d:ac:96:48:23:b6:f0:42:15",
	ClientID:    "client1",
	Password:    "secret",
}

func TestCreateAndRedeem(t *testing.T) {
	t.Run("single use", func(t *testing.T) {
		s := newTestService(t, true)

		resp, err := s.Create(testDeposit)
		require.NoError(t, err)
		assert.Len(t, resp.PairingCode, CodeLength)
		assert.WithinDuration(t, time.Now().Add(DefaultCodeTTL), resp.Expires, 5*time.Second)
		assert.Contains(t, resp.Installers.Linux, "https://rport.example.com/api/v1/pairing/"+resp.PairingCode)
		assert.Contains(t, resp.Installers.Windows, "https://rport.example.com/api/v1/pairing/"+resp.PairingCode)

		got, err := s.Redeem(resp.PairingCode)
		require.NoError(t, err)
		assert.Equal(t, testDeposit, got)

		_, err = s.Redeem(resp.PairingCode)
		assert.ErrorIs(t, err, ErrCodeNotFound)
	})

	t.Run("multi use", func(t *testing.T) {
		s := newTestService(t, false)

		resp, err := s.Create(testDeposit)
		require.NoError(t, err)
		for i := 0; i < 2; i++ {
			_, err = s.Redeem(resp.PairingCode)
			require.NoError(t, err)
		}
	})

	t.Run("unknown code", func(t *testing.T) {
		s := newTestService(t, true)
		_, err := s.Redeem("doesnotexist")
		assert.ErrorIs(t, err, ErrCodeNotFound)
	})

	t.Run("codes differ", func(t *testing.T) {
		s := newTestService(t, true)
		a, err := s.Create(testDeposit)
		require.NoError(t, err)
		b, err := s.Create(testDeposit)
		require.NoError(t, err)
		assert.NotEqual(t, a.PairingCode, b.PairingCode)
	})

	t.Run("invalid credentials", func(t *testing.T) {
		s := newTestService(t, true)
		_, err := s.Create(Deposit{ClientID: "client1", Password: "a\nb"})
		assert.ErrorIs(t, err, ErrInvalidCredentials)
	})
}

func TestDetectOS(t *testing.T) {
	assert.Equal(t, OSLinux, DetectOS("curl/8.5.0", ""))
	assert.Equal(t, OSWindows, DetectOS("Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.1", ""))
	assert.Equal(t, OSLinux, DetectOS("WindowsPowerShell/5.1", "linux"))
	assert.Equal(t, OSWindows, DetectOS("curl/8.5.0", "Windows"))
	assert.Equal(t, OSLinux, DetectOS("curl/8.5.0", "plan9"))
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0600))
}

func TestDownloads(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "rport_1.0.9_linux_x86_64.tar.gz", "old")
	writeFile(t, dir, "rport_1.0.10_linux_x86_64.tar.gz", "new")
	writeFile(t, dir, "rport_1.0.10_linux_armv7.tar.gz", "arm")
	writeFile(t, dir, "rport_1.0.10_windows_x86_64.zip", "win")
	// none of the following may be offered
	writeFile(t, dir, "rportd_1.0.10_linux_x86_64.tar.gz", "server")
	writeFile(t, dir, "rport_1.0.10_windows_x86_64.tar.gz", "wrong extension")
	writeFile(t, dir, "rport_1.0.10_linux_x86_64.tar.gz.sig", "signature")
	writeFile(t, dir, "notes.txt", "notes")
	require.NoError(t, os.Mkdir(filepath.Join(dir, "rport_2.0.0_linux_arm64.tar.gz"), 0700))
	secret := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(secret, []byte("secret"), 0600))
	if runtime.GOOS != "windows" {
		require.NoError(t, os.Symlink(secret, filepath.Join(dir, "rport_2.0.0_linux_s390x.tar.gz")))
	}

	d := NewDownloads(dir)

	linux, err := d.Latest(OSLinux)
	require.NoError(t, err)
	require.Len(t, linux, 2)
	assert.Equal(t, "armv7", linux[0].Arch)
	assert.Equal(t, "x86_64", linux[1].Arch)
	assert.Equal(t, "rport_1.0.10_linux_x86_64.tar.gz", linux[1].Name)
	// sha256 of "new"
	assert.Equal(t, "11507a0e2f5e69d5dfa40a62a1bd7b6ee57e6bcd85c67c9b8431b36fff21c437", linux[1].SHA256)

	windows, err := d.Latest(OSWindows)
	require.NoError(t, err)
	require.Len(t, windows, 1)
	assert.Equal(t, "rport_1.0.10_windows_x86_64.zip", windows[0].Name)

	path, ok := d.Path("rport_1.0.9_linux_x86_64.tar.gz")
	assert.True(t, ok)
	assert.Equal(t, filepath.Join(dir, "rport_1.0.9_linux_x86_64.tar.gz"), path)
	for _, name := range []string{"notes.txt", "rportd_1.0.10_linux_x86_64.tar.gz", "rport_2.0.0_linux_s390x.tar.gz", "rport_2.0.0_linux_arm64.tar.gz", "../secret", ""} {
		_, ok := d.Path(name)
		assert.False(t, ok, name)
	}

	// a changed file gets a new checksum, a removed file is no longer offered
	writeFile(t, dir, "rport_1.0.10_linux_x86_64.tar.gz", "changed content")
	require.NoError(t, os.Remove(filepath.Join(dir, "rport_1.0.10_linux_armv7.tar.gz")))
	linux, err = d.Latest(OSLinux)
	require.NoError(t, err)
	require.Len(t, linux, 1)
	assert.NotEqual(t, "11507a0e2f5e69d5dfa40a62a1bd7b6ee57e6bcd85c67c9b8431b36fff21c437", linux[0].SHA256)
}

func TestDownloadsMissingDir(t *testing.T) {
	d := NewDownloads(filepath.Join(t.TempDir(), "missing"))
	got, err := d.Latest(OSLinux)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestQuoting(t *testing.T) {
	assert.Equal(t, `'plain'`, quoteForShell("plain"))
	assert.Equal(t, `'it'\''s $HOME `+"`id`"+` "x"'`, quoteForShell("it's $HOME `id` \"x\""))
	assert.Equal(t, `'it''s $env:x "y"'`, quoteForPowerShell(`it's $env:x "y"`))
	assert.Equal(t, `"a\\b\"c$d"`, quoteForTOML(`a\b"c$d`))
}

func TestRenderInstallerLinux(t *testing.T) {
	s := newTestService(t, true)
	writeFile(t, s.cfg.DownloadsDir, "rport_1.0.0_linux_x86_64.tar.gz", "new")
	writeFile(t, s.cfg.DownloadsDir, "rport_1.0.0_linux_arm64.tar.gz", "arm")
	writeFile(t, s.cfg.DownloadsDir, "rport_1.0.0_windows_x86_64.zip", "win")

	d := testDeposit
	d.Password = `pa'ss"w$(id)o\rd`

	var out strings.Builder
	require.NoError(t, s.RenderInstaller(&out, OSLinux, d))
	script := out.String()

	assert.True(t, strings.HasPrefix(script, "#!/bin/sh\n"))
	assert.Contains(t, script, "BASE_URL='https://rport.example.com/api/v1/pairing'")
	assert.Contains(t, script, "--proto '=https'")
	assert.Contains(t, script, "ARCHIVE='rport_1.0.0_linux_x86_64.tar.gz'")
	assert.Contains(t, script, "SHA256='11507a0e2f5e69d5dfa40a62a1bd7b6ee57e6bcd85c67c9b8431b36fff21c437'")
	assert.Contains(t, script, "ARCHIVE='rport_1.0.0_linux_arm64.tar.gz'")
	assert.NotContains(t, script, "windows")
	assert.Contains(t, script, `  server = "https://rport.example.com:8080"`)
	assert.Contains(t, script, `  fingerprint = "36:98:56:12:f3:dc:e5:8d:ac:96:48:23:b6:f0:42:15"`)
	assert.Contains(t, script, `  auth = "client1:pa'ss\"w$(id)o\\rd"`)

	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no shell available to check the syntax of the script")
	}
	cmd := exec.Command(shell, "-n")
	cmd.Stdin = strings.NewReader(script)
	res, err := cmd.CombinedOutput()
	require.NoError(t, err, string(res))
}

func TestRenderInstallerWindows(t *testing.T) {
	s := newTestService(t, true)
	writeFile(t, s.cfg.DownloadsDir, "rport_1.0.0_linux_x86_64.tar.gz", "new")

	var out strings.Builder
	require.NoError(t, s.RenderInstaller(&out, OSWindows, testDeposit))
	assert.Contains(t, out.String(), "throw 'The server does not offer an rport client for Windows.'")

	writeFile(t, s.cfg.DownloadsDir, "rport_1.0.0_windows_x86_64.zip", "new")
	out.Reset()
	require.NoError(t, s.RenderInstaller(&out, OSWindows, testDeposit))
	script := out.String()
	assert.Contains(t, script, "$baseUrl = 'https://rport.example.com/api/v1/pairing'")
	assert.Contains(t, script, "$archive = 'rport_1.0.0_windows_x86_64.zip'")
	assert.Contains(t, script, "$sha256 = '11507a0e2f5e69d5dfa40a62a1bd7b6ee57e6bcd85c67c9b8431b36fff21c437'")
	assert.Contains(t, script, `  auth = "client1:secret"`)
	assert.NotContains(t, script, "throw 'The server does not offer")
}

func TestRenderInstallerRejectsMultilineValues(t *testing.T) {
	s := newTestService(t, true)
	var out strings.Builder

	d := testDeposit
	d.Password = "a\nRPORT_PAIRING_CONFIG_EOF\nrm -rf /"
	assert.Error(t, s.RenderInstaller(&out, OSLinux, d))

	d = testDeposit
	d.ConnectURL = "https://rport.example.com\n'@"
	assert.Error(t, s.RenderInstaller(&out, OSWindows, d))
}
