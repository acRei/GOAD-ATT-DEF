# GOAD-Mini Setup Log

**Project:** Active Directory Attack & Detection Lab
**Stage:** Week 1, GOAD-Mini walkthrough
**Build completed:** Dec 22, 2026
**Status:** ✅ GOAD-Mini deployed and provisioned (`failed=0`)

---

## 1. Goal

Before building the full lab, deploy **GOAD-Mini** (a one-DC version of Orange Cyberdefense's Game of Active Directory) on its default network, without pfSense. That way the tooling and the documentation workflow get learned first. GOAD-Light and the segmented network design come in Week 2.

### Walkthrough phases

| Phase | What | Status |
|---|---|---|
| 1. Prereqs | Vagrant, VMware utility, plugins, WSL | ✅ Done |
| 2. Deploy | Clone GOAD, build Mini | ✅ Done |
| 3. Connect Kali | Put Kali on GOAD's network | ✅ Done |
| 4. Recon | Nmap, SMB/LDAP enumeration | ✅ Done |
| 5. First attacks | ESC1 → Domain Admin → DCSync | ✅ Done |
| 6. Write-up | Walkthrough + detection phase | ⏳ In progress |

---

## 2. Host environment

| Component | Version / detail |
|---|---|
| Host OS | Windows 11 |
| CPU / RAM | Ryzen 7 5700X3D / 32 GB DDR4 |
| Hypervisor | VMware Workstation Pro **25H2** |
| Vagrant | Installed (Windows), with VC++ 2019 redistributable |
| Vagrant VMware Utility | **1.0.24** (needed a registry fix, see Issue 2) |
| Vagrant plugins | `vagrant-reload` 0.0.1, `vagrant-vmware-desktop` 3.0.5, `winrm` 2.3.9, `winrm-fs` 1.3.5, `winrm-elevated` 1.2.3 |
| WSL distro | Debian |
| Python (WSL) | 3.13.5 |
| Git (WSL) | 2.47.3 |
| GOAD location | `D:\GOAD` (WSL path: `/mnt/d/GOAD`) |

**Why WSL:** GOAD's installer uses Ansible, which runs on Linux. WSL runs the installer, and Vagrant (a Windows program) drives VMware Workstation. GOAD has to be cloned onto a Windows drive so VMware can reach the files.

**Install location:** on the host PC, not inside a VM. GOAD is an installer that builds VMs. Running it inside a VM would need nested virtualization.

---

## 3. Final lab state

| Item | Value |
|---|---|
| GOAD instance ID | `39ebae-goad-mini-vmware` |
| Lab / Provider / Provisioner | GOAD-Mini / vmware / local |
| VM name (Vagrant) | `GOAD-Mini-DC01` |
| Hostname | **kingslanding** (DC01) |
| Domain | **sevenkingdoms.local** |
| OS | Windows Server 2019 (Defender **enabled**) |
| DC IP | **192.168.56.10** |
| Lab network | **VMnet5**, host-only, `192.168.56.0/24`, DHCP **off** (created by hand, see Issue 5) |
| Vagrant NAT adapter | VMnet8 (NAT). Forwarded ports: 5985→55985, 5986→55986, 22→2222 |
| Vagrant base box | `StefanScherer/windows_2019` v2021.05.15 (cached, so rebuilds skip the download) |
| Final play recap | `dc01: ok=18 changed=6 unreachable=0 failed=0 skipped=2` |

**Vulnerabilities seen during provisioning (notes for later phases):**
- ADCS installed, with the **ESC1** certificate template added (`vulns/adcs_templates`) → target for certificate-abuse attacks.

**Notes:**
- Vagrant VMs run **headless** and **don't appear in the Workstation Library** automatically. To see one: run `vmrun list` to get the `.vmx` path, then use File → Open. It shows up as `provider: GOAD-Mini-DC01`.

---

## 4. Build commands (as run)

### Prereq checks (PowerShell)
```
vagrant --version
vagrant plugin list
Get-Service vagrant-vmware-utility
```

### Plugin install (PowerShell)
```
vagrant plugin install vagrant-reload vagrant-vmware-desktop winrm winrm-fs winrm-elevated
```

### WSL prep (Debian)
```
sudo apt update && sudo apt install python3 python3-pip python3-venv libpython3-dev git
```

### Clone and build (Debian)
```
cd /mnt/d/
git clone https://github.com/Orange-Cyberdefense/GOAD.git
cd GOAD
./goad.sh -t install -l GOAD-Mini -p vmware
```
- The first run of `goad.sh` sets up its own Python venv and Ansible collections, creates `~/.goad/goad.ini`, shows the settings, and asks `Create lab with theses settings? (y/N)`.

### Resuming a failed build on the existing instance (GOAD console)
```
./goad.sh
load 39ebae-goad-mini-vmware
install
```
- Re-running `-t install -l ...` creates a **new** instance every time. Use `load` + `install` to continue the one that already exists.

---

## 5. Issues and fixes

### Issue 1: WinRM plugins "missing" from `vagrant plugin list`
- **Symptom:** after `vagrant plugin install winrm winrm-fs winrm-elevated` reported success, `plugin list` still only showed `vagrant-reload` and `vagrant-vmware-desktop`. The output was full of "Successfully uninstalled …" lines.
- **Cause:** Vagrant already ships these gems built in. It installs the plugin, finds its own copies cover it, and leaves it off `plugin list` (which only lists add-on plugins).
- **Fix:** none needed. The later WinRM connection to the DC worked, which confirms it.
- **Also:** the "Thank you for installing the Vagrant VMware Desktop plugin…" message prints with every plugin install. It's generic, not an error.

### Issue 2: Vagrant VMware Utility can't detect VMware Workstation 25H2
- **Symptom (installer):** `Vagrant VMware Utility requires a valid installation of VMware Workstation. Please install VMware Workstation and then run this installer again.` Workstation was installed and working.
- **Symptom (service):** after the installer was forced through, the `vagrant-vmware-utility` (`VagrantVMware`) service showed **Stopped**, and `Restart-Service` failed with `Failed to start service`.
- **Root cause:** a known bug (hashicorp/vagrant-vmware-desktop issue #177). Newer Workstation versions register only in the **64-bit** registry. Utility 1.0.24 reads only the **32-bit** view (`WOW6432Node`). The installer can't find Workstation, and the service can't build its VMware install info, so it stops right after starting.
- **What didn't work:** upgrading to the newest utility (1.0.24). Creating a partial `WOW6432Node\...\VMware Workstation` key with only `InstallPath` let the installer through, but the service still wouldn't start.
- **Fix (admin PowerShell):**
  ```
  reg copy "HKLM\SOFTWARE\VMware, Inc.\VMware Workstation" "HKLM\SOFTWARE\WOW6432Node\VMware, Inc.\VMware Workstation" /s /f
  reg add "HKLM\SOFTWARE\WOW6432Node\VMware, Inc." /v Core /t REG_SZ /d "VMware Workstation" /f
  net start VagrantVMware
  Get-Service vagrant-vmware-utility    # → Running
  ```
  - `reg copy`: mirrors all of VMware's real registry values into the 32-bit view the utility reads
  - `Core` value: goes on the **parent** key (`VMware, Inc.`). The service needs it to start.
- **No reboot required.**
- **Healthy log check:** `C:\ProgramData\HashiCorp\vagrant-vmware-desktop\logs\utility.log` ends with `api service start: host=127.0.0.1 port=9922`. A broken one shows `failed to generate VMware installation information`.
- **Undo later:** if HashiCorp fixes the installer, the `WOW6432Node\VMware, Inc.` key can be removed.

### Issue 3: msiexec log file couldn't be written
- **Symptom:** `msiexec /i ... /l*v "$env:USERPROFILE\Desktop\vmu-install.log"` gave `Error opening installation log file`.
- **Likely cause:** the Desktop is redirected (probably through OneDrive), so that path doesn't exist.
- **Fix if needed again:** write the log to a folder that exists, e.g. `"$env:TEMP\vmu-install.log"`.

### Issue 4: Linux path mistakes in WSL
- `cd mnt/d` failed. It needs the leading slash (`/mnt/d`), because `/mnt` is at the filesystem root.
- `cd /GOAD` failed. The leading slash means "at the root." The clone was at `/mnt/d/GOAD`, so from `/mnt/d` the right command is `cd GOAD` (relative).
- `./goad.sh` failed with "No such file" because the shell wasn't in the GOAD folder yet.

### Issue 5: Host-only network IP collision, then VMnet creation failure
- **Symptom A:** `The host only network with the IP '192.168.56.10' would collide with another device 'Ethernet 2'.` The build stopped.
- **Cause A:** a Windows adapter named **Ethernet 2** was already holding an address in `192.168.56.0/24`. Suspected to be a VirtualBox Host-Only adapter, since VirtualBox defaults to 192.168.56.1.
- **Fix A:** disabled the adapter (admin PowerShell): `Disable-NetAdapter -Name "Ethernet 2" -Confirm:$false`. It can be restored with `Enable-NetAdapter`.
- **Symptom B:** next run: `Vagrant failed to create a new VMware networking device … Failed to create new device`.
- **Cause B:** the utility couldn't create a VMnet on Workstation 25H2 (same family of compatibility problems as Issue 2).
- **Fix B:** created the network by hand so Vagrant would reuse it. Virtual Network Editor → Change Settings → Add Network → **VMnet5**:
  - Host-only ✅
  - Connect a host virtual adapter ✅
  - Use local DHCP ❌ (GOAD uses static IPs)
  - Subnet `192.168.56.0`, mask `255.255.255.0`
- ⚠️ **Never click "Restore Defaults"** in the Virtual Network Editor. It would wipe other VMnets.

### Issue 6: WinRM couldn't get the VM's address
- **Symptom:** the VM was cloned and started, then: `The box is not able to report an address for WinRM to connect to yet … Providing error stop`.
- **Cause:** Vagrant timed out while Windows Server was still on its slow first boot.
- **Fix:** checked that `VMnetDHCP` and `VMware NAT Service` were running and that VMnet8 was NAT with DHCP on. Then resumed the **same** instance from the GOAD console (`load <instance>` → `install`).

### Issue 7: Kali kept losing its static IP on the GOAD network
- **Symptom:** a VMnet5 NIC was added to Kali (`eth1`) and given an address with `sudo ip addr add 192.168.56.100/24 dev eth1`, but pings to 192.168.56.10 got `Destination Host Unreachable`, and `ip -br a` showed eth1 UP with **no address at all**.
- **Cause:** Kali's NetworkManager manages eth1 and keeps trying DHCP on it. VMnet5 has no DHCP server, so the attempt fails and NetworkManager clears the interface, taking the manual IP with it.
- **Fix (permanent, survives reboots):**
  ```
  sudo nmcli con add type ethernet ifname eth1 con-name goad
  sudo nmcli con mod goad ipv4.addresses 192.168.56.100/24
  sudo nmcli con mod goad ipv4.method manual
  sudo nmcli con mod goad ipv6.method disabled
  sudo nmcli con up goad
  ```
  - No gateway on purpose, so Kali's internet and default route stay on eth0.
- **Lesson:** `nmap -Pn` reporting "Host is up" proves nothing, because `-Pn` skips host discovery. "Filtered" on every port plus "unreachable" replies from your *own* other IP means a routing or interface problem, not a firewall.

---

## 6. How to troubleshoot this without help (method)
1. **Search the exact error text in quotes**, plus the version ("25H2"). Skip answers from years ago.
2. **Check the tool's GitHub Issues before forums**, sorted by newest. Bugs that show up right after a big version jump are almost always recent and get diagnosed there first.
3. **Read the logs.** A service that "won't start" says nothing. `utility.log` names the actual failure.
4. **Learn the underlying concept.** 64-bit Windows splits the registry, and 32-bit programs get sent to `WOW6432Node`. "Installer can't find a program that's clearly installed" is a pattern to recognize.
