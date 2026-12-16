# Patches for the pre-built user interface

The user interface of rport is not part of this repository. The servers of this fork use the last build that was
published by the upstream project. That build does not know the built-in pairing service and the ssh terminal of
this fork, so six of its files are changed after the download.

## Usage

```shell
cd /var/lib/rport/docroot
curl -LSs https://download.openrport.io/frontend/stable/latest.php -o f.zip && unzip -qq -o f.zip && rm -f f.zip
python3 scripts/frontend/patch_frontend.py /var/lib/rport/docroot
```

The script keeps the original files in `/var/lib/rport/docroot.orig-nuxt`. It stops without writing anything, if a
file is not the expected build or has been patched before. Users have to reload the user interface once without
cache after the patch.

## What is changed

| File | Change |
|------|--------|
| `useClientAccess.2e13f3c1.js` | "Install client" sends the API token to the pairing service, if it is the built-in one of the same server. Without it the built-in service answers with 401 and no install command is shown. |
| `ClientAccessInstall.0f852ada.js`, `index.4166a9f4.js` | The install command only gets the options the installer of this fork knows: `-x` for remote commands and `-s` for remote scripts. The options for file transfer, sudo and Tacoscript are hidden. |
| `_slug_.7bf04a1c.js` | "Add tunnel" offers "Open SSH in the browser" for the service SSH. It is checked by default, as "Enable RDP via browser" is. |
| `useTunnels.2e65fc8b.js` | "Launch Tunnel" opens the terminal page for a ssh tunnel with http proxy, without asking for a username. "Copy" copies the URL of the page. |
| `entry.91d7abef.js` | The cookies `token` and `is_authenticated` are set for the path `/`. Before, they got the path of the page the user was on. A reload on another page signed the user out, and the ssh terminal could not see the session, which it needs for stored credentials. Both cookies get the attributes `Secure` (over https) and `SameSite=Strict`, so they are neither sent without TLS nor with requests coming from other sites. |

To apply a newer version of the script to files that have been patched before, copy the originals back first:
`cp /var/lib/rport/docroot.orig-nuxt/* /var/lib/rport/docroot/_nuxt/`.

The file names contain the hash of the build. A newer build of the user interface needs a new version of the script.
