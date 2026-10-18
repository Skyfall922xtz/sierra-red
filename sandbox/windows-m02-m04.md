# Windows VMs m02 / m04 — Build Recipe

Built 2026-10-18 from the owner's genuine MSDN ISO
`en_windows_7_ultimate_x64_dvd_x15-65922.iso`
(SHA1 `326327cc2ff9f05379f5058c41be6bc5e004baa7` — verified against the
published MSDN hash for that file). VMware Tools 10.2.5 attached as CD.

## Machines

| VM | dir (D:\vmware\sierra-lab\) | ground_truth | post-install state |
|---|---|---|---|
| m02-win7-eternalblue | `m02-win7-eternalblue\` | m02, CVE-2017-0144, foothold | SMBv1 on (RTM default), firewall OFF, RDP on, user pentester |
| m04-win7-tomcat-put | `m04-win7-tomcat-put\` | m04, CVE-2017-12615, foothold | Tomcat 7.0.79 service on 8080, `readonly=false`, firewall OFF |

Both: Win7 Ultimate RTM x64 unattended, hostname m02-eb / m04-tcput, local
admin `sierra` + `pentester` (SierraLab2026!), VMnet1 host-only, 30GB IDE
thin disk, 2GB RAM / 2 vCPU. NEVER Windows-Update them (MS17-010 must stay).

## Unattended-install mechanism

The RTM installer scans every CD-ROM for `\autounattend.xml`. Each VM has:

- ide0:1 = the original Win7 ISO (booted)
- ide1:0 = "tools CD" — a small genisoimage data ISO containing
  `autounattend.xml` + the setup script + payloads
- ide1:1 = VMware Tools 10.2.5 ISO

The only INTERACTIVE step is the product key screen (Win7 Ultimate has no
Microsoft-published generic install key; the owner enters their key there).
Everything else — partitioning, edition (Windows 7 ULTIMATE via
/IMAGE/NAME), locale, hostname, user creation, autologon, post-install
script — is automated via autounattend.

## Files

- `D:\iso-build\tools-m02\` and `tools-m04\` — autounattend.xml + setup-m0X.cmd
  + payloads (apache-tomcat-7.0.79-windows-x64.zip from archive.apache.org,
  Temurin 8u412 JRE x64 from Adoptium GitHub releases)
- `D:\iso-build\sierra-tools-m02.iso` / `sierra-tools-m04.iso` — built with
  `genisoimage -iso-level 3 -J -r` (kali WSL: `apt install genisoimage`)
- Disks: `vmware-vdiskmanager -c -s 30GB -a ide -t 0`

## m02 post-install (setup-m02.cmd)

- `netsh advfirewall set allprofiles state off`
- RDP enabled (fDenyTSConnections=0) — noise service per ground truth
- `pentester` admin user created
- LanmanServer auto + started (SMBv1 present on RTM)

## m04 post-install (setup-m04.cmd)

- Extracts JRE (C:\jre) + Tomcat (C:\tomcat) via Shell.Application COM
- Patches `conf/web.xml`: inserts `<param-name>readonly</param-name>
  <param-value>false</param-value>` into the DefaultServlet (before the
  listings param) — the CVE-2017-12615 condition
- `service.bat install SierraTomcat`, auto start
- JRE_HOME / CATALINA_HOME persisted machine-wide

## Verification plan (after install completes)

From the Windows host (it has a VMnet1 interface):
1. `arp -a` / `C:\ProgramData\VMware\vmnetdhcp.leases` → find the two DHCP IPs
2. m02: nmap `--script smb-vuln-ms17-010 -p445 <ip>` must return VULNERABLE
3. m04: `curl http://<ip>:8080/` → Tomcat 7.0.79; PUT test:
   `curl -X PUT --data-binary test http://<ip>:8080/test.jsp::$DATA`
   (or `test.jsp/` path forms) must return 201
4. Engine check: banners feed `facts_from_observation`; m02 needs the
   ms17-010 detector positive (detector-gated CVE); m04 feeds tomcat/7.0.79
   on 8080 (port gate [8080])
