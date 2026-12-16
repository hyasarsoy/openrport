package clienttunnel

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

// SSHCredentialKeyPrefix marks a vault entry as a credential for the browser based ssh terminal.
// The key of such an entry is "ssh:<username>", for example "ssh:root".
const SSHCredentialKeyPrefix = "ssh:"

// sshTokenTTL is the time a browser has to open the websocket after the connection form has been sent.
const sshTokenTTL = time.Minute

var (
	// ErrSSHCredentialsNotAuthenticated is returned if the request does not belong to a signed-in user.
	ErrSSHCredentialsNotAuthenticated = errors.New("not signed in")
	// ErrSSHCredentialsForbidden is returned if the user is not allowed to use stored credentials.
	ErrSSHCredentialsForbidden = errors.New("not allowed to use stored credentials")
	// ErrSSHTerminalForbidden is returned if the user is not allowed to open a terminal on the client.
	ErrSSHTerminalForbidden = errors.New("not allowed to open a terminal on this client")
	// ErrSSHCredentialsVaultLocked is returned if the vault is locked or not initialized.
	ErrSSHCredentialsVaultLocked = errors.New("vault is locked")
	// ErrSSHCredentialNotFound is returned if there is no such credential for the client.
	ErrSSHCredentialNotFound = errors.New("stored credential not found")
)

// SSHCredentialRef identifies a stored credential without its secret.
type SSHCredentialRef struct {
	ID       int
	Username string
	// Global is true for a credential that is not bound to a single client.
	Global bool
}

// SSHCredential is a stored credential including its secret.
type SSHCredential struct {
	SSHCredentialRef
	Password   string
	PrivateKey string
}

// SSHCredentialProvider authenticates the users of the ssh terminal and gives it access to credentials stored on
// the server. All methods authenticate and authorize the user by the given request.
type SSHCredentialProvider interface {
	// AuthorizeSSHTerminal returns the name of the signed-in user, if allowed to open tunnels to the client.
	AuthorizeSSHTerminal(r *http.Request, clientID string) (string, error)
	ListSSHCredentials(r *http.Request, clientID string) ([]SSHCredentialRef, error)
	GetSSHCredential(r *http.Request, clientID string, id int) (*SSHCredential, error)
}

// SSHUsernameFromVaultKey returns the username of a vault key like "ssh:root".
func SSHUsernameFromVaultKey(key string) (string, bool) {
	if !strings.HasPrefix(key, SSHCredentialKeyPrefix) {
		return "", false
	}
	username := strings.TrimSpace(strings.TrimPrefix(key, SSHCredentialKeyPrefix))
	if username == "" || strings.ContainsAny(username, " \t\r\n") {
		return "", false
	}
	return username, true
}

// IsSSHPrivateKey tells a private key in PEM format from a password.
func IsSSHPrivateKey(secret string) bool {
	s := strings.TrimSpace(secret)
	return strings.HasPrefix(s, "-----BEGIN ") && strings.Contains(s, "PRIVATE KEY-----")
}

// NewSSHCredential builds a credential from a decrypted vault value.
func NewSSHCredential(ref SSHCredentialRef, secret string) *SSHCredential {
	c := &SSHCredential{SSHCredentialRef: ref}
	if IsSSHPrivateKey(secret) {
		// guacd expects a trailing newline after the last line of the key
		c.PrivateKey = strings.TrimSpace(strings.ReplaceAll(secret, "\r\n", "\n")) + "\n"
	} else {
		c.Password = secret
	}
	return c
}

// sshToken transports the connection parameters from the form request to the websocket request.
type sshToken struct {
	username   string
	password   string
	privateKey string
	passphrase string
	width      string
	height     string
	fontSize   string
	created    time.Time
}

type sshTokenStore struct {
	mu     sync.Mutex
	tokens map[string]*sshToken
	now    func() time.Time
}

func newSSHTokenStore() *sshTokenStore {
	return &sshTokenStore{tokens: map[string]*sshToken{}, now: time.Now}
}

func (s *sshTokenStore) Add(id string, t *sshToken) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeExpired()
	t.created = s.now()
	s.tokens[id] = t
}

// Take returns the token and removes it, so it can be used once only.
func (s *sshTokenStore) Take(id string) *sshToken {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeExpired()
	t := s.tokens[id]
	delete(s.tokens, id)
	return t
}

func (s *sshTokenStore) removeExpired() {
	deadline := s.now().Add(-sshTokenTTL)
	for id, t := range s.tokens {
		if t.created.Before(deadline) {
			delete(s.tokens, id)
		}
	}
}
