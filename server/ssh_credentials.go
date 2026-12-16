package chserver

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	errors2 "github.com/openrport/openrport/server/api/errors"
	"github.com/openrport/openrport/server/api/users"
	"github.com/openrport/openrport/server/auditlog"
	"github.com/openrport/openrport/server/clients/clienttunnel"
	"github.com/openrport/openrport/server/vault"
	chshare "github.com/openrport/openrport/share"
)

// sshCredentialsTokenCookie is the cookie the user interface keeps the API token of a signed-in user in.
// Cookies are shared by all ports of a host, so the browser sends it to the tunnel proxy as well.
// Without the user interface, the token can be sent as bearer token in the Authorization header.
const sshCredentialsTokenCookie = "token"

// sshCredentialsScopeURI is the API route the token must be valid for to use stored credentials.
const sshCredentialsScopeURI = "/api/v1/vault" //nolint:gosec // a route, not a credential

// AuthorizeSSHTerminal implements clienttunnel.SSHCredentialProvider.
func (al *APIListener) AuthorizeSSHTerminal(r *http.Request, clientID string) (string, error) {
	user, err := al.sshTerminalUser(r, clientID)
	if err != nil {
		return "", err
	}
	return user.Username, nil
}

// ListSSHCredentials implements clienttunnel.SSHCredentialProvider.
// It returns the vault entries with a key like "ssh:<username>" of the client and those not bound to a client,
// as far as the user is allowed to read them.
func (al *APIListener) ListSSHCredentials(r *http.Request, clientID string) ([]clienttunnel.SSHCredentialRef, error) {
	user, err := al.sshCredentialsUser(r, clientID)
	if err != nil {
		return nil, err
	}

	keys, err := al.vaultManager.ListKeys(r.Context())
	if err != nil {
		return nil, err
	}

	refs := []clienttunnel.SSHCredentialRef{}
	for _, key := range keys {
		if !isMemberOf(user, key.RequiredGroup) {
			continue
		}
		ref, ok := sshCredentialRef(key.ID, key.ClientID, key.Key, clientID)
		if ok {
			refs = append(refs, ref)
		}
	}
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].Global != refs[j].Global {
			return !refs[i].Global
		}
		return refs[i].Username < refs[j].Username
	})

	return refs, nil
}

// GetSSHCredential implements clienttunnel.SSHCredentialProvider.
func (al *APIListener) GetSSHCredential(r *http.Request, clientID string, id int) (*clienttunnel.SSHCredential, error) {
	user, err := al.sshCredentialsUser(r, clientID)
	if err != nil {
		return nil, err
	}

	value, found, err := al.vaultManager.GetOne(r.Context(), id, user)
	if err != nil {
		var apiErr errors2.APIError
		if errors.As(err, &apiErr) && apiErr.HTTPStatus == http.StatusForbidden {
			return nil, clienttunnel.ErrSSHCredentialsForbidden
		}
		return nil, err
	}
	if !found {
		return nil, clienttunnel.ErrSSHCredentialNotFound
	}

	ref, ok := sshCredentialRef(value.ID, value.ClientID, value.Key, clientID)
	if !ok {
		return nil, clienttunnel.ErrSSHCredentialNotFound
	}

	al.Infof("stored ssh credential %d (%s) used by user %q for client %q", ref.ID, value.Key, user.Username, clientID)
	if entry := al.auditLog.Entry(auditlog.ApplicationVault, "ssh.credential.use"); entry != nil {
		entry.Username = user.Username
		entry.RemoteIP = chshare.RemoteIP(r)
		entry.WithID(ref.ID).WithClientID(clientID).WithRequest(map[string]string{"key": value.Key}).Save()
	}

	return clienttunnel.NewSSHCredential(ref, value.Value), nil
}

// isMemberOf reports whether the user is a member of the group. An empty group has all users as members.
func isMemberOf(user *users.User, group string) bool {
	if group == "" {
		return true
	}
	for _, g := range user.GetGroups() {
		if g == group {
			return true
		}
	}
	return false
}

// sshCredentialRef returns the reference of a vault entry if it is a ssh credential usable for the client.
func sshCredentialRef(id int, entryClientID, key, clientID string) (clienttunnel.SSHCredentialRef, bool) {
	username, ok := clienttunnel.SSHUsernameFromVaultKey(key)
	if !ok || clientID == "" {
		return clienttunnel.SSHCredentialRef{}, false
	}
	if entryClientID != "" && entryClientID != clientID {
		return clienttunnel.SSHCredentialRef{}, false
	}
	return clienttunnel.SSHCredentialRef{ID: id, Username: username, Global: entryClientID == ""}, true
}

// sshTerminalToken returns the API token of a tunnel proxy request.
func sshTerminalToken(r *http.Request) string {
	if auth := r.Header.Get("Authorization"); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	cookie, err := r.Cookie(sshCredentialsTokenCookie)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// sshTerminalUser returns the signed-in user of a tunnel proxy request, if allowed to open tunnels to the client.
func (al *APIListener) sshTerminalUser(r *http.Request, clientID string) (*users.User, error) {
	token := sshTerminalToken(r)
	if token == "" {
		return nil, clienttunnel.ErrSSHCredentialsNotAuthenticated
	}

	authorized, tokenCtx, err := al.checkBearerToken(r.Context(), token, sshCredentialsScopeURI, http.MethodGet)
	if err != nil || !authorized || tokenCtx == nil {
		return nil, clienttunnel.ErrSSHCredentialsNotAuthenticated
	}

	user, err := al.userService.GetByUsername(tokenCtx.AppClaims.Username)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, clienttunnel.ErrSSHCredentialsNotAuthenticated
	}

	if al.userService.SupportsGroupPermissions() {
		if err := al.userService.CheckPermission(user, users.PermissionTunnels); err != nil {
			return nil, clienttunnel.ErrSSHTerminalForbidden
		}
	}

	clientGroups, err := al.clientGroupProvider.GetAll(r.Context())
	if err != nil {
		return nil, err
	}
	if err := al.clientService.CheckClientAccess(clientID, user, clientGroups); err != nil {
		var apiErr errors2.APIError
		if errors.As(err, &apiErr) && apiErr.HTTPStatus == http.StatusForbidden {
			return nil, clienttunnel.ErrSSHTerminalForbidden
		}
		return nil, err
	}

	return user, nil
}

// sshCredentialsUser returns the signed-in user of a tunnel proxy request, if allowed to open tunnels to the
// client and to read the vault.
func (al *APIListener) sshCredentialsUser(r *http.Request, clientID string) (*users.User, error) {
	user, err := al.sshTerminalUser(r, clientID)
	if err != nil {
		if errors.Is(err, clienttunnel.ErrSSHTerminalForbidden) {
			return nil, clienttunnel.ErrSSHCredentialsForbidden
		}
		return nil, err
	}

	if al.userService.SupportsGroupPermissions() {
		if err := al.userService.CheckPermission(user, users.PermissionVault); err != nil {
			return nil, clienttunnel.ErrSSHCredentialsForbidden
		}
	}

	if al.vaultManager == nil || al.vaultManager.IsLocked() {
		return nil, clienttunnel.ErrSSHCredentialsVaultLocked
	}

	return user, nil
}

var _ clienttunnel.SSHCredentialProvider = (*APIListener)(nil)
var _ vault.UserDataProvider = (*users.User)(nil)
