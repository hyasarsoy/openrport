package chserver

import (
	"errors"
	"net/http"
	"sort"

	errors2 "github.com/openrport/openrport/server/api/errors"
	"github.com/openrport/openrport/server/api/users"
	"github.com/openrport/openrport/server/clients/clienttunnel"
	"github.com/openrport/openrport/server/vault"
)

// sshCredentialsTokenCookie is the cookie the user interface keeps the API token of a signed-in user in.
// Cookies are shared by all ports of a host, so the browser sends it to the tunnel proxy as well.
const sshCredentialsTokenCookie = "token"

// sshCredentialsScopeURI is the API route the token must be valid for to use stored credentials.
const sshCredentialsScopeURI = "/api/v1/vault" //nolint:gosec // a route, not a credential

// ListSSHCredentials implements clienttunnel.SSHCredentialProvider.
// It returns the vault entries with a key like "ssh:<username>" of the client and those not bound to a client.
func (al *APIListener) ListSSHCredentials(r *http.Request, clientID string) ([]clienttunnel.SSHCredentialRef, error) {
	if _, err := al.sshCredentialsUser(r); err != nil {
		return nil, err
	}

	keys, err := al.vaultManager.ListKeys(r.Context())
	if err != nil {
		return nil, err
	}

	refs := []clienttunnel.SSHCredentialRef{}
	for _, key := range keys {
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
	user, err := al.sshCredentialsUser(r)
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

	return clienttunnel.NewSSHCredential(ref, value.Value), nil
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

// sshCredentialsUser returns the signed-in user of a tunnel proxy request, if allowed to read the vault.
func (al *APIListener) sshCredentialsUser(r *http.Request) (*users.User, error) {
	cookie, err := r.Cookie(sshCredentialsTokenCookie)
	if err != nil || cookie.Value == "" {
		return nil, clienttunnel.ErrSSHCredentialsNotAuthenticated
	}

	authorized, tokenCtx, err := al.checkBearerToken(r.Context(), cookie.Value, sshCredentialsScopeURI, http.MethodGet)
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
		for _, permission := range []string{users.PermissionVault, users.PermissionTunnels} {
			if err := al.userService.CheckPermission(user, permission); err != nil {
				return nil, clienttunnel.ErrSSHCredentialsForbidden
			}
		}
	}

	if al.vaultManager == nil || al.vaultManager.IsLocked() {
		return nil, clienttunnel.ErrSSHCredentialsVaultLocked
	}

	return user, nil
}

var _ clienttunnel.SSHCredentialProvider = (*APIListener)(nil)
var _ vault.UserDataProvider = (*users.User)(nil)
