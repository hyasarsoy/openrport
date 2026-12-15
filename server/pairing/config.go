package pairing

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultCodeTTL      = 5 * time.Minute
	MinCodeTTL          = 30 * time.Second
	MaxCodeTTL          = time.Hour
	DefaultDownloadsDir = "pairing-downloads"
)

// Config holds the settings of the built-in pairing service.
type Config struct {
	Enabled        bool          `mapstructure:"enabled"`
	URL            string        `mapstructure:"url"`
	DownloadsDir   string        `mapstructure:"downloads_dir"`
	CodeTTL        time.Duration `mapstructure:"code_ttl"`
	RequireAuth    bool          `mapstructure:"require_auth"`
	SingleUseCodes bool          `mapstructure:"single_use_codes"`
}

// ParseAndValidate checks the settings and fills in defaults that depend on the data directory.
func (c *Config) ParseAndValidate(dataDir string) error {
	if !c.Enabled {
		return nil
	}

	c.URL = strings.TrimRight(strings.TrimSpace(c.URL), "/")
	if c.URL == "" {
		return errors.New("pairing.url is required when the built-in pairing service is enabled")
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("pairing.url: invalid url %q", c.URL)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("pairing.url must not contain credentials, a query or a fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		// installer scripts carry client credentials, so plain http is accepted for local testing only
		if !isLoopbackHost(u.Hostname()) {
			return errors.New("pairing.url must use https, plain http is accepted for loopback addresses only")
		}
	default:
		return errors.New("pairing.url: schema must be http or https")
	}

	if c.CodeTTL == 0 {
		c.CodeTTL = DefaultCodeTTL
	}
	if c.CodeTTL < MinCodeTTL || c.CodeTTL > MaxCodeTTL {
		return fmt.Errorf("pairing.code_ttl must be between %s and %s", MinCodeTTL, MaxCodeTTL)
	}

	if c.DownloadsDir == "" {
		c.DownloadsDir = filepath.Join(dataDir, DefaultDownloadsDir)
	}

	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
