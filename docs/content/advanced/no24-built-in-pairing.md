---
title: "Built-in pairing service"
weight: 24
slug: built-in-pairing-service
---
{{< toc >}}

## At a glance

Pairing is what happens when you click "Install Client" on the user interface. The interface asks a pairing
service for a short-lived code, and the machine you want to connect downloads an installer script by that code.

By default, the rport server points to an external pairing service. The client credentials you pair are sent to
that service, and the installer scripts it returns download the rport client from other third-party servers.

With the built-in pairing service, rportd does all of this itself:

* The pairing code is created by your rport server and never leaves it.
* The installer script is rendered by your rport server.
* The rport client is downloaded from your rport server and verified by its SHA-256 checksum.

No other service and no other host is involved.

## Enable the service

Add the following to your `rportd.conf` and restart the server.

```toml
[pairing]
  enabled = true
  ## The public URL of the API, as reachable from the machines you want to pair.
  url = "https://rport.example.com"
```

When enabled, the setting `pairing_url` of the `[server]` section is ignored.
The API reports the built-in service as `pairing_url` on `/api/v1/status`.

The URL must use https, because the installer scripts contain client credentials.
Plain http is accepted for `localhost` and loopback addresses only, to make local testing possible.

## Provide the client archives

The installer scripts download the rport client from the directory `pairing-downloads` inside the data directory
of the server, for example `/var/lib/rport/pairing-downloads`. Use `downloads_dir` to change the location.

Copy the client archives of a release into this directory, without renaming them.

```text
/var/lib/rport/pairing-downloads/rport_1.0.0_linux_x86_64.tar.gz
/var/lib/rport/pairing-downloads/rport_1.0.0_linux_arm64.tar.gz
/var/lib/rport/pairing-downloads/rport_1.0.0_windows_x86_64.zip
```

The directory is read again on each pairing. A restart of the server is not needed after adding a new version.
If archives of more than one version are present, the newest version is used.
Files with other names are ignored and are not offered for download.

The checksum of each archive is computed by the server and written into the installer script.
The script refuses to install a download that does not match.

## Pair a client

Use the "Install Client" button of the user interface, or the API.

```bash
curl -u admin:<PASSWORD> https://rport.example.com/api/v1/pairing \
  -H 'Content-Type: application/json' \
  -d '{"client_id": "<CLIENT_AUTH_ID>", "password": "<CLIENT_AUTH_PASSWORD>"}'
```

The response has the commands to run on the machine you want to connect.

```json
{
  "pairing_code": "y7o2tfkPkcUr",
  "expires": "2026-12-15T11:51:25Z",
  "installers": {
    "linux": "curl -fsSL 'https://rport.example.com/api/v1/pairing/y7o2tfkPkcUr' -o rport-installer.sh\nsudo sh rport-installer.sh",
    "windows": "..."
  }
}
```

By default, the installed client does not execute remote commands or scripts.
Run the installer with `-x` to enable remote commands, or with `-s` to enable remote commands and scripts.

## Security

The built-in service differs from the stand-alone pairing service in the following points.

* Creating a pairing code requires a user of the Administrators group. Set `require_auth = false` only if your
  user interface cannot send its API token to the pairing service.
* The client credentials of the request must exist on the server. Unknown credentials are rejected.
* The server URL and the fingerprint written into the installer are always those of the server itself.
  The values `connect_url` and `fingerprint` of the request are accepted for compatibility, but ignored.
* A pairing code has 12 characters, is valid for five minutes and can be used once.
  Use `code_ttl` and `single_use_codes` to change this.
* Requests with a wrong pairing code count as failed logins. An address that keeps guessing is banned
  according to `max_failed_login` and `ban_time` of the `[api]` section.
* The installer restricts the client configuration to root and the user of the service, and removes itself
  after a successful installation.

A pairing code is part of the URL of the installer. It appears in the access log of the API and of a reverse
proxy in front of it. With `single_use_codes = true` a logged code is of no use, because it has been consumed.

## Settings

| Setting            | Default                        | Description                                         |
|--------------------|--------------------------------|-----------------------------------------------------|
| `enabled`          | `false`                        | Turns the built-in pairing service on.              |
| `url`              |                                | Public URL of the API. Required.                    |
| `downloads_dir`    | `<data_dir>/pairing-downloads` | Directory with the client archives.                 |
| `code_ttl`         | `5m`                           | Lifetime of a pairing code, between `30s` and `1h`. |
| `require_auth`     | `true`                         | Only administrators can create pairing codes.       |
| `single_use_codes` | `true`                         | A pairing code is invalid after its first use.      |
