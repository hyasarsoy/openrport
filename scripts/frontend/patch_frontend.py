#!/usr/bin/env python3
"""Patches the pre-built rport user interface for this fork.

The user interface is not part of this repository. It is the last build published by the upstream project,
downloaded from https://download.openrport.io/frontend/stable/latest.php and extracted to the doc_root of the API.
This script changes six files of that build in place. See README.md in this directory for what is changed and why.

Usage: patch_frontend.py [DOC_ROOT] [BACKUP_DIR]

DOC_ROOT defaults to /var/lib/rport/docroot, BACKUP_DIR to DOC_ROOT + ".orig-nuxt".
Nothing is written, if one of the files does not look like the expected build.
"""
import os
import shutil
import sys

DOC_ROOT = sys.argv[1] if len(sys.argv) > 1 else '/var/lib/rport/docroot'
P = os.path.join(DOC_ROOT, '_nuxt') + '/'
B = (sys.argv[2] if len(sys.argv) > 2 else DOC_ROOT.rstrip('/') + '.orig-nuxt').rstrip('/') + '/'

# file -> list of (text to find, replacement, expected number of occurrences)
R={
'useClientAccess.2e13f3c1.js':[
(r'w(m.pairingUrl,{method:"post",data:t})',r'w(m.pairingUrl,{method:"post",data:t,headers:String(m.pairingUrl).indexOf(location.origin+"/")===0?{Authorization:"Bearer "+decodeURIComponent((document.cookie.match(/(?:^|; )token=([^;]*)/)||[])[1]||"")}:{}})',1)],
'entry.91d7abef.js':[
(r'e.set("token",d,{expires:v}),e.set("is_authenticated",!0,{expires:v})',r'e.remove("token",{path:"/dashboard"}),e.remove("is_authenticated",{path:"/dashboard"}),e.set("token",d,{expires:v,path:"/",secure:location.protocol==="https:",sameSite:"strict"}),e.set("is_authenticated",!0,{expires:v,path:"/",secure:location.protocol==="https:",sameSite:"strict"})',1),
(r'function S(){e.remove("token"),e.remove("is_authenticated")}',r'function S(){e.remove("token",{path:"/"}),e.remove("is_authenticated",{path:"/"}),e.remove("token",{path:"/dashboard"}),e.remove("is_authenticated",{path:"/dashboard"}),e.remove("token"),e.remove("is_authenticated")}',1)],
'_slug_.7bf04a1c.js':[
(r'e(n)==="rdp"||e(n)==="forwarding"&&e(d)==="rdp"?(a(),T("div",',r'e(n)==="rdp"||e(n)==="ssh"||e(n)==="forwarding"&&e(d)==="rdp"?(a(),T("div",',2),
(r'label:"Enable RDP via browser"',r'label:e(n)==="ssh"?"Open SSH in the browser":"Enable RDP via browser"',2),
(r'Y.value||z.value',r'(Y.value&&(n.value==="rdp"||n.value==="ssh"||n.value==="forwarding"&&d.value==="rdp")||z.value)',4),
(r'Y=p(!1),z=p(!1),I=p(!1)',r'Y=p(!0),z=p(!1),I=p(!1)',2)],
'useTunnels.2e65fc8b.js':[
(r'if(i.scheme===f.SSH||i.scheme===f.RDP&&!i.http_proxy){',r'if((i.scheme===f.SSH||i.scheme===f.RDP)&&!i.http_proxy){',1),
(r'if(t?a=`${r}://${t}@${c}${l}`:a=`${r}://${c}${l}`,e.scheme==="vnc")',r'if(e.scheme==="ssh"&&e.http_proxy?a=`https://${c}${l}/`+(t?"?username="+encodeURIComponent(t):""):t?a=`${r}://${t}@${c}${l}`:a=`${r}://${c}${l}`,e.scheme==="vnc")',1),
(r'e.scheme===f.SSH&&m.isChromeBrowser.value&&s.sshUseChromeApp',r'e.scheme===f.SSH&&!e.http_proxy&&m.isChromeBrowser.value&&s.sshUseChromeApp',1),
(r'e.scheme===f.SSH?n=`ssh ${d} -p ${e.lport}`:',r'e.scheme===f.SSH&&!e.http_proxy?n=`ssh ${d} -p ${e.lport}`:e.scheme===f.SSH?n=`https://${d}:${e.lport}`:',1)],
'ClientAccessInstall.0f852ada.js':[
(r'U.value&&(_+=" -x"),V.value&&S=="linux"&&(_+=" -s"),b.value&&(_+=" -r"),$.value&&S=="linux"&&(_+=" -b"),p.value&&(_+=" -i"),',r'U.value&&(_+=" -x"),V.value&&(_+=" -s"),',1),
(r'label:"Enable remote script and command execution"',r'label:"Enable remote command execution"',1),
(r'label:"Give remote scripts and commands sudo rights (Linux only)"',r'label:"Enable remote script execution"',1),
(r'class:"mt-2",label:"Enable file transfer"}',r'class:"hidden",label:"Enable file transfer"}',1),
(r'class:"mt-2",label:"Enable file transfer sudo rights (Linux only)"}',r'class:"hidden",label:"Enable file transfer sudo rights (Linux only)"}',1),
(r'class:"mt-2",label:"Install Tacoscript"}',r'class:"hidden",label:"Install Tacoscript"}',1)],
'index.4166a9f4.js':[
(r'm.value&&(_+=" -x"),l.value&&B=="linux"&&(_+=" -s"),g.value&&(_+=" -r"),V.value&&B=="linux"&&(_+=" -b"),n.value&&(_+=" -i"),',r'm.value&&(_+=" -x"),l.value&&(_+=" -s"),',1),
(r'label:"Enable remote script and command execution"',r'label:"Enable remote command execution"',1),
(r'label:"Give remote scripts and commands sudo rights (Linux only)"',r'label:"Enable remote script execution"',1),
(r'label:"Enable file transfer",class:"mt-2"}',r'label:"Enable file transfer",class:"hidden"}',1),
(r'label:"Enable file transfer sudo rights (Linux only)",class:"mt-2"}',r'label:"Enable file transfer sudo rights (Linux only)",class:"hidden"}',1),
(r'label:"Install Tacoscript",class:"mt-2"}',r'label:"Install Tacoscript",class:"hidden"}',1)],
}
S = {}
for f, rs in R.items():
    s = open(P + f, encoding='utf-8').read()
    for o, n, c in rs:
        if s.count(o) != c:
            sys.exit('%s does not look like the expected build (already patched?): %r found %d times, expected %d'
                     % (f, o[:50], s.count(o), c))
        s = s.replace(o, n)
    S[f] = s
os.makedirs(B, exist_ok=True)
for f, s in S.items():
    if not os.path.exists(B + f):
        shutil.copy2(P + f, B + f)
    with open(P + f, 'w', encoding='utf-8') as fh:
        fh.write(s)
print('patched %d files, originals are in %s' % (len(S), B))
