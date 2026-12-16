package chserver

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/openrport/openrport/server/clients/clienttunnel"
)

func TestSSHCredentialRef(t *testing.T) {
	testCases := []struct {
		name          string
		entryClientID string
		key           string
		clientID      string
		want          clienttunnel.SSHCredentialRef
		wantOK        bool
	}{
		{name: "entry of the client", entryClientID: "c1", key: "ssh:root", clientID: "c1", want: clienttunnel.SSHCredentialRef{ID: 5, Username: "root"}, wantOK: true},
		{name: "entry for all clients", entryClientID: "", key: "ssh:deploy", clientID: "c1", want: clienttunnel.SSHCredentialRef{ID: 5, Username: "deploy", Global: true}, wantOK: true},
		{name: "entry of another client", entryClientID: "c2", key: "ssh:root", clientID: "c1"},
		{name: "not a ssh credential", entryClientID: "c1", key: "db-password", clientID: "c1"},
		{name: "unknown client of the tunnel", entryClientID: "", key: "ssh:root", clientID: ""},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := sshCredentialRef(5, tc.entryClientID, tc.key, tc.clientID)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}
