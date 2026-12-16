package clientconfig

import (
	"net/http"
	"net/url"
	"strings"
)

// RedactedValue replaces secrets in a configuration that is shown to users.
const RedactedValue = "[redacted]"

// sensitiveHeaders are the headers whose values are secrets.
var sensitiveHeaders = map[string]bool{
	"Authorization":       true,
	"Proxy-Authorization": true,
	"Cookie":              true,
	"X-Api-Key":           true,
	"X-Auth-Token":        true,
}

// Redacted returns a copy of the configuration without the secrets it holds: the password of the client
// authentication, credentials of the proxy, of tunnels and of sensitive headers. The configuration is reported
// by the client and shown to every user with access to the client, who must not learn the credentials.
func (c *Config) Redacted() *Config {
	if c == nil {
		return nil
	}
	r := *c

	if user, _, found := strings.Cut(r.Client.Auth, ":"); found {
		r.Client.Auth = user + ":" + RedactedValue
	} else if r.Client.Auth != "" {
		r.Client.Auth = RedactedValue
	}
	if r.Client.AuthPass != "" {
		r.Client.AuthPass = RedactedValue
	}
	r.Client.Proxy = redactURLString(r.Client.Proxy)
	r.Client.ProxyURL = redactURL(r.Client.ProxyURL)

	if r.Client.Tunnels != nil {
		r.Client.Tunnels = nil
		for _, t := range c.Client.Tunnels {
			if t == nil {
				r.Client.Tunnels = append(r.Client.Tunnels, nil)
				continue
			}
			tc := *t
			if tc.AuthPassword != "" {
				tc.AuthPassword = RedactedValue
			}
			r.Client.Tunnels = append(r.Client.Tunnels, &tc)
		}
	}

	if r.Connection.HeadersRaw != nil {
		r.Connection.HeadersRaw = make([]string, len(c.Connection.HeadersRaw))
		for i, h := range c.Connection.HeadersRaw {
			name, _, found := strings.Cut(h, ":")
			if found && sensitiveHeaders[http.CanonicalHeaderKey(strings.TrimSpace(name))] {
				h = name + ": " + RedactedValue
			}
			r.Connection.HeadersRaw[i] = h
		}
	}
	if r.Connection.HTTPHeaders != nil {
		r.Connection.HTTPHeaders = c.Connection.HTTPHeaders.Clone()
		for name := range r.Connection.HTTPHeaders {
			if sensitiveHeaders[http.CanonicalHeaderKey(name)] {
				r.Connection.HTTPHeaders[name] = []string{RedactedValue}
			}
		}
	}

	return &r
}

func redactURL(u *url.URL) *url.URL {
	if u == nil || u.User == nil {
		return u
	}
	c := *u
	if _, hasPassword := u.User.Password(); hasPassword {
		c.User = url.UserPassword(u.User.Username(), RedactedValue)
	}
	return &c
}

func redactURLString(s string) string {
	if s == "" {
		return s
	}
	u, err := url.Parse(s)
	if err != nil {
		// cannot tell the credentials apart from the rest
		if strings.Contains(s, "@") {
			return RedactedValue
		}
		return s
	}
	return redactURL(u).String()
}
