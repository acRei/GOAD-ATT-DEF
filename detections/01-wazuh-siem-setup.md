# Detection Phase — Wazuh SIEM Setup

**Date:** Dec 23, 2026
**Manager:** Wazuh 5.0.0 all-in-one on Ubuntu VM — `192.168.56.50` (VMnet5)
**Agent:** `kingslanding` (DC, 192.168.56.10), Wazuh agent 5.0.0, status **Active**
**Pipeline:** DC Security event log → Wazuh agent → manager (1514/1515) → indexer → dashboard

## Architecture
- Ubuntu VM given a second NIC on **VMnet5** (ens37, static `192.168.56.50/24`) so it shares the lab subnet with the DC. Agent↔manager traffic stays on VMnet5 (host-only); no internet needed at runtime.
- Dashboard: `https://192.168.56.50` (admin login = indexer admin password).

## Setup gotchas (worth documenting — all cost real time)

### G1: Ubuntu Server has no `nmcli`
NetworkManager is a desktop tool; Ubuntu Server uses **netplan / systemd-networkd**. The Kali-style `nmcli` commands fail with `command not found`. Static IP via netplan:
```yaml
# /etc/netplan/99-goad.yaml  (chmod 600)
network:
  version: 2
  ethernets:
    ens37:
      dhcp4: no
      addresses: [192.168.56.50/24]
```
`sudo netplan apply`

### G2: No clipboard on a headless VMware console
Copy/paste into the raw VMware text console doesn't work (no GUI for the tools to hook). Fix: **SSH in from the Windows host** using Windows Terminal, which has paste. Enabled sshd with `sudo systemctl enable --now ssh`.

### G3: Host-only networks have no internet → installer downloaded nothing
VMnet4/VMnet5 are host-only (isolated). The Wazuh installer silently pulled nothing. Fix: added a temporary **NAT adapter** (VMnet8) for the download. Internet is only needed at install time.

### G4: Default route went out the dead MGMT interface
Two default routes existed; the MGMT one had **no metric (=0)** and beat the NAT route (metric 1024), sending all traffic to a dead end. Fix (temporary, for install):
```
sudo ip route del default via 10.10.30.1 dev ens33
```
NAT default then wins. (Reverts on reboot — fine, since runtime needs no internet.)

### G5: Wazuh download URL changed (4.x → 5.x)
The old `https://packages.wazuh.com/4.x/wazuh-install.sh` now returns **403 from S3/CloudFront** (path removed). Current (per official quickstart):
```
curl -sO https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-install-5.0.0.sh
sudo bash ./wazuh-install-5.0.0.sh -a
```
Diagnosing the 403: `curl -sSIL <url>` showed `server: AmazonS3`, which meant the *origin* refused (bad path), not a VPN/proxy.

### G6: Trailing comma in the printed admin password
The installer log prints `Password: <pw>,` — the comma is log punctuation, not part of the password. Authoritative value:
```
sudo grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2-
```

### Agent deployment
Used the dashboard's **Deploy new agent** wizard (OS Windows, server `192.168.56.50`, name `kingslanding`) so the agent version matched the manager. The DC downloads the MSI over its NAT and connects to the manager over VMnet5.

### G7: Wazuh 5.0 architecture changes (vs 4.x)
- **Paths moved:** manager at `/var/wazuh-manager`, config at `/etc/wazuh-manager` (not `/var/ossec`). Main log is `wazuh-manager.log` (not `ossec.log`).
- **No local `alerts.json`.** Filebeat is removed; the manager ships events straight to the indexer via a built-in **indexer connector**. Detection moved into the indexer as **Security Analytics** using a Sigma-like rule syntax — so the classic `local_rules.xml` + `wazuh-logtest` workflow from 4.x no longer applies.
- **Indexer binds to `127.0.0.1:9200`** (localhost only). Query it from the Ubuntu box as `https://localhost:9200`; not reachable on the VMnet5 IP.
- **The working view is "Threat Hunting"**, not generic Discover. Discover with a manually chosen index pattern (`wazuh-events-v5*`) shows raw events but free-text search won't reach the nested WCS fields. The Threat Hunting module auto-wires the right index and shows findings with named rules + MITRE mapping.

### G8: Indexer stopped accepting events — disk flood-stage watermark
- **Symptom:** dashboard empty; `wazuh-manager.log` spammed `status 429 ... disk usage exceeded flood-stage watermark, index has read-only-allow-delete block`; `Bulk operation summary: 597 total, 0 success, 597 failures`.
- **Cause:** the indexer is OpenSearch, which flips all indices **read-only** when its disk crosses ~95%. The VM's root LV was only **10 GB** (94% full).
- **Root cause of the small disk:** Ubuntu's guided LVM install allocated only 10 GB of an 18.22 GB volume group to root, leaving 8.22 GB free in the VG (`vgs` → `VFree 8.22g`). The 20 GB virtual disk could not be *expanded* in VMware because of a snapshot — but expansion was not needed.
- **Fix (no snapshot removal, no VMDK change):**
  ```
  sudo lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv   # 10G -> 18.2G
  sudo resize2fs /dev/ubuntu-vg/ubuntu-lv               # grow ext4 online
  ```
  Root FS went 9.8G/94% -> 18G/52%. OpenSearch **auto-released** the read-only block once disk dropped below the watermark (`cluster_block_exception: 0`, "back in sync"); no manual API call needed. Manual clear if ever required: `curl -k -u admin -X PUT https://localhost:9200/_all/_settings -H 'Content-Type: application/json' -d '{"index.blocks.read_only_allow_delete": null}'`.
- **Lesson:** events generated while the indexer was blocked were dropped (597 failures) — telemetry must be re-generated after the fix.

## Key concept
By default Wazuh **indexes alerts, not raw events** — an event is only surfaced if it matches a rule (level > 0). Windows has a built-in ruleset (logon failures, etc.), but **ADCS events (4886/4887) have no built-in rule**, so ESC1 is collected but produces no finding until a custom rule is written. That's the core detection-engineering deliverable.

## Verified working
- Agent `kingslanding` Active; events flowing (confirmed in the Threat Hunting dashboard).
- Built-in rules fire for the spray (Logon failed), pass-the-hash / admin logons (NTLM authentication, Special privileges assigned), mapped to MITRE (Valid Accounts, Access Token Manipulation, Brute Force).
- ESC1 (4887) confirmed as a **gap**: the attack runs and logs on the DC, but produces no Wazuh finding — the custom detection fills this.

## Next
- Author the ESC1 / DCSync / spray detections (Sigma-like, in Security Analytics) and validate each against the captured telemetry.
