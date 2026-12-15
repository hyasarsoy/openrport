---
title: "SSH terminal in the browser"
weight: 25
slug: ssh-terminal
---
{{< toc >}}

## At a glance

A tunnel with the scheme `ssh` and the option `http_proxy` brings the shell of the remote machine into the browser.
No ssh client is needed on the machine of the user. The rport server connects to the remote ssh server through the
tunnel by using `guacd`, the same daemon the [RDP proxy](no19-rdp-proxy.md) uses.

The javascript of the terminal is served by the rport server itself. No other host is involved.

## Prerequisites

* `guacd` 1.4 or newer with ssh support has to be running on the rport server, and `guacd_address` must be set.
  Private keys in the OpenSSH format and ed25519 keys are not supported by older versions.
* `tunnel_proxy_cert_file` and `tunnel_proxy_key_file` must be set up, as for the RDP proxy.

## Open a terminal

Create the tunnel with the scheme `ssh` and the http proxy.

```bash
curl -u admin:<PASSWORD> -X PUT \
"https://rport.example.com/api/v1/clients/<CLIENT_ID>/tunnels?remote=22&scheme=ssh&http_proxy=true&acl=<YOUR_IP>"
```

Open `https://rport.example.com:<LPORT>/` with the port of the response. Enter the username and either a password
or a private key. These values are passed through to the remote machine and are not stored.

Paste into the terminal with Ctrl+Shift+V or the middle mouse button.

The host key of the remote ssh server is not verified. The connection between the rport server and the remote
machine is the tunnel, which the rport client has opened to its own ssh server.

## Stored credentials

Credentials can be stored in the [vault](../get-started/no13-vault.md) of the rport server. Create a vault entry
of the type `secret` with

* the key `ssh:<username>`, for example `ssh:root`,
* the password or the private key in PEM format as value,
* the client ID of the machine. An entry without client ID can be used for all clients.

The form of the terminal then offers the entry as "Stored credential". The secret is sent from the vault to
`guacd` only. It is never sent to the browser.

A stored credential can be used, if all of the following is true.

* The user is signed in to the user interface in the same browser. The terminal page reads the API token from the
  cookie of the user interface. This requires the user interface and the tunnels to be served under the same host name.
* The user has the permissions `vault` and `tunnels`, and is a member of the `required_group` of the entry, if set.
* The vault is unlocked.
* The entry belongs to the client of the tunnel, or to no client.

Each use is written to the log of the server with the user, the client and the ID of the entry.

Keep in mind: everybody who can use a stored credential gets a shell on the remote machine with it.
Restrict the vault entries with `required_group`, and tunnels with `acl`.
