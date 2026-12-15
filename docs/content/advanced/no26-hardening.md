---
title: "Hardening for exposure to the internet"
weight: 26
slug: hardening
---
{{< toc >}}

## At a glance

An rport server gives its users a shell on every connected machine. Treat it like a jump host.
This page lists what to set up before the server manages machines that matter. The order is the order of priority.

## Do not expose the user interface to everybody

The connections of the rport clients need to be reachable from everywhere, the user interface and the API do not.
Put them on different ports and restrict the port of the API.

```toml
[server]
  ## where the rport clients connect to
  address = "0.0.0.0:8080"

[api]
  address = "0.0.0.0:443"
  ## offices, VPN gateways and administrators only
  allowed_networks = ['203.0.113.0/24', '198.51.100.7']
```

`allowed_networks` is enforced by the rport server. The installer of the
[built-in pairing service](no24-built-in-pairing.md) stays reachable for all, because it is fetched by the machines
to be paired. Add the same restriction to the firewall of the host, if the machines you pair come from known
networks. A VPN in front of the API is better than both.

Allow ssh to the host of the rport server from the same networks only, with keys only.

## Tell the server which proxies to trust

The server uses the IP address of a visitor for the ACL of tunnels, for `allowed_networks`, for banning visitors
after failed logins and for logging. The header `X-Forwarded-For` is only used, if the request comes from a proxy
listed in `trusted_proxies` of the `[server]` section. By default, these are proxies on the same host.

* Without a reverse proxy in front of the server, set `trusted_proxies = []`.
* With a reverse proxy on another host, list its address. Otherwise all visitors share the address of the proxy.

## Logins

```toml
[api]
  ## TOTP for all users
  totp_enabled = true
  ## hours; the default is 720
  max_token_lifetime = 8
  password_min_length = 14
  password_zxcvbn_minscore = 3
  max_failed_login = 5
  ban_time = 3600
  tls_min = "1.3"
```

* Remove `auth = "admin:..."` from the `[api]` section. Use `auth_file` or `auth_user_table` with bcrypt hashes.
* Give every person an own user. Use user groups with the permissions they need, and restrict them to
  [client groups](../get-started/no04-client-groups.md). Only a few users should be in `Administrators`.
* Set `jwt_secret` to a long random value and keep it. Changing it signs all users out.
* Set `key_seed` to a long random value. Give the `fingerprint` of the server to all clients, so they refuse
  to connect to another server.

## Tunnels

* Create every tunnel with an ACL (`acl=<IP>`). A tunnel without ACL is open to everybody who finds its port.
  Limit the ports for tunnels with `used_ports` and open only these in the firewall.
* Let tunnels close when idle. Do not use `skip_idle_timeout`.
* The session cookie of the user interface is sent by browsers to every port of the host name. The rport server
  does not forward it to the service behind a tunnel with http proxy, but a script of such a service running in the
  browser can read it. To separate tunnels from the user interface completely, serve them under another host name:
  `tunnel_host = "tunnels.example.com"`. The [ssh terminal](no25-ssh-terminal.md) can then not check the login,
  and has to be used with `ssh_terminal_require_login = false` and an ACL.
* Keep `ssh_terminal_require_login = true` otherwise.

## Clients

* One client authentication per machine: `auth_multiuse_creds = false` and `equate_clientauthid_clientid = true`.
  A stolen credential then cannot be used to add other machines.
* On the machines, allow only what is needed in `rport.conf`: leave `[remote-scripts]` disabled where commands are
  enough, narrow `[remote-commands] allow`, keep `tunnel_allowed` to the addresses and ports you need.
* Do not let the rport client run as root. Give its user the sudo rules it needs, and no others.

## Vault

* Store passwords and keys as entries of the type `secret` with a `required_group`.
* Lock the vault when it is not in use. It is locked after each restart of the server.

## Operations

* Keep `enable_audit_log = true` and ship the audit log and the log of the server to another machine.
* Back up the data directory. It holds the client credentials, the users and the vault.
* Run `rportd` as an unprivileged user. Give the binary `CAP_NET_BIND_SERVICE` for ports below 1024.
* Watch the [releases](https://github.com/hyasarsoy/openrport/releases) and update.

## Known limits

* The user interface is a pre-built file set of the upstream project, which is no longer maintained. It keeps the
  API token in a cookie that scripts can read.
* The ssh terminal does not verify the host key of the remote ssh server. The connection to it is the tunnel
  of the rport client.
* The passwords of client authentications are readable through the API by users with the permission to manage them.
