# Phase 4: Recon (GOAD-Mini)

**Date:** Dec 22–23, 2026
**Attacker:** Kali, 192.168.56.100 (eth1 on VMnet5)
**Target:** kingslanding.sevenkingdoms.local, 192.168.56.10 (Windows Server 2019, build 17763)
**Evidence folder (Kali):** `~/goad/recon/`

| Time (local) | Action | Output file |
|---|---|---|
| Dec 22 ~23:26 | Full TCP service scan | `recon/dc01-full.{nmap,gnmap,xml}` |
| Dec 22 ~23:40 | SMB fingerprint (nxc) | `recon/nxc-smb.txt` |
| Dec 22 ~23:40 | Null-session user listing | `recon/nxc-null-users.txt` |
| Dec 22 ~23:50 | Null-session RID brute | `recon/nxc-rid-brute.txt` |
| Dec 22 ~23:50 | Anonymous LDAP user search | `recon/nxc-ldap-anon.txt` |
| Dec 22 ~23:50 | ADCS web enrollment check | (curl, HTTP status only) |
| Dec 23 00:01 | Kerberos user enumeration | `recon/krb5-enum.txt` |
| Dec 23 ~08:59 | AS-REP roast attempt (9 users) | (terminal only) |
| Dec 23 ~09:02 | Password policy via null session | `recon/nxc-passpol.txt` |
| Dec 23 ~09:05 | Spray: username = password, 1 attempt per user (NTLM/SMB) | `recon/spray-user-as-pass.txt` |
| Dec 23 ~09:08 | Kerberos retry of robert.baratheon (`-k`) | (terminal only) |

*(Timestamps are kept on purpose: they're used later to find this activity in the DC's logs when writing detections.)*

---

## Setup
- Added `192.168.56.10 kingslanding.sevenkingdoms.local sevenkingdoms.local kingslanding` to Kali's `/etc/hosts`, because Kerberos and LDAP tools need name resolution.

## 1. Service scan
```
sudo nmap -sC -sV -p- -T4 -oA recon/dc01-full 192.168.56.10
```
**Open ports:** 53 DNS · 80 IIS 10.0 · 88 Kerberos · 135 RPC · 139 NetBIOS · 389/636 LDAP(S) · 445 SMB · 464 kpasswd · 593 RPC/HTTP · 3268/3269 Global Catalog · 3389 RDP · 5985/5986 WinRM · 9389 ADWS · 47001 HTTPAPI · 49664–49899 dynamic RPC

**Reading it:**
- The 53/88/389/636/3268/3269/464 set identifies the host as a **domain controller**.
- `rdp-ntlm-info` leaks the domain (`SEVENKINGDOMS` / `sevenkingdoms.local`), host (`KINGSLANDING`) and OS build without authentication.
- SMB: **signing enabled and required**, SMB 3.1.1, **no SMBv1**.
- LDAP certificate SAN holds OID `1.3.6.1.4.1.311.25.1` (DC GUID), meaning a **certificate issued by an enterprise CA**. ADCS is present.
- 5986 WinRM cert is `CN=VAGRANT`, a lab/build artifact. Not representative of a real environment.
- Kerberos clock skew to Kali: 0s (needed for Kerberos attacks; the limit is 5 min).

## 2. SMB / anonymous enumeration
```
nxc smb 192.168.56.10
nxc smb 192.168.56.10 -u '' -p '' --users
nxc smb 192.168.56.10 -u '' -p '' --rid-brute
nxc ldap 192.168.56.10 -u '' -p '' --users
curl -s -o /dev/null -w "%{http_code}\n" http://192.168.56.10/certsrv/
```

| Test | Result | Assessment |
|---|---|---|
| SMB banner | `signing:True`, `SMBv1:None`, `Null Auth:True` | Null session accepted at the protocol level |
| Null session `--users` | Authenticated as `sevenkingdoms.local\:` but **no users returned** | Anonymous user listing blocked ✅ |
| Null session `--rid-brute` | `STATUS_ACCESS_DENIED` (LSAD) | Anonymous SID/RID lookups blocked ✅ |
| Anonymous LDAP search | `000004DC … a successful bind must be completed` | Anonymous LDAP reads blocked ✅ |
| LDAP banner | **`signing:None`, `channel binding:Never`** | ⚠️ **Finding:** LDAP signing and channel binding aren't enforced, so **NTLM relay to LDAP** is possible |
| `GET /certsrv/` | **401** | ⚠️ **Finding:** ADCS Web Enrollment is exposed with NTLM auth, an **ESC8** relay surface |

**Takeaway:** the DC is hardened against *anonymous enumeration* but not against *NTLM relay* to LDAP or ADCS HTTP. SMB relay to the DC itself is blocked by required signing.

## 3. Kerberos user enumeration
**Technique:** Kerberos answers differently for real and fake usernames *before* any password check (pre-auth required vs `KDC_ERR_C_PRINCIPAL_UNKNOWN`). That confirms valid accounts with no credentials and no lockout risk.
**ATT&CK:** T1087.002 (Account Discovery: Domain Account)

**Wordlist:** `recon/users.txt`, 22 candidate names built from the domain's theme in `first.last` format, plus `administrator`, `guest`, `krbtgt`.

```
nmap -p 88 --script krb5-enum-users \
  --script-args "krb5-enum-users.realm=sevenkingdoms.local,userdb=recon/users.txt" \
  192.168.56.10 | tee recon/krb5-enum.txt
```

**Valid principals found (9):**
- administrator
- robert.baratheon
- cersei.lannister
- jaime.lannister
- tywin.lannister
- renly.baratheon
- stannis.baratheon
- lord.varys
- maester.pycelle

**Not found:** guest (likely disabled), krbtgt (expected: not returned by this method), and the Stark/Targaryen/other names. They belong to other GOAD domains or don't exist.

**Detection note for later:** this produces a burst of Kerberos AS-REQ failures from a single source (event 4768 with failure codes, and 4771) in a few seconds.

## 4. Unauthenticated credential attacks

### AS-REP roasting (T1558.004)
```
grep -oE '[a-z.]+@' recon/krb5-enum.txt | tr -d '@' > recon/valid-users.txt
impacket-GetNPUsers sevenkingdoms.local/ -usersfile recon/valid-users.txt -no-pass -dc-ip 192.168.56.10 -format hashcat
```
**Result:** all 9 users returned `doesn't have UF_DONT_REQUIRE_PREAUTH set`. No roastable accounts. **Control C3.** (In full GOAD the AS-REP roastable user is in a domain that Mini doesn't include.)

### Password policy
```
nxc smb 192.168.56.10 -u '' -p '' --pass-pol
```
**Result:** null session connects, but no policy is returned. **Control C4.** The lockout threshold is unknown, so any spraying was capped at **one attempt per account**.

### Spray: username as password (T1110.003)
```
nxc smb 192.168.56.10 -u recon/valid-users.txt -p recon/valid-users.txt --no-bruteforce --continue-on-success
```
**Result:** no valid credentials. 8 users returned `STATUS_LOGON_FAILURE`. **robert.baratheon returned `STATUS_ACCOUNT_RESTRICTION`**, a different error.

**Follow-up:** retried robert.baratheon over Kerberos, which avoids NTLM restrictions:
```
nxc smb kingslanding.sevenkingdoms.local -u robert.baratheon -p robert.baratheon -k
```
**Result:** `KDC_ERR_PREAUTH_FAILED`, so the password was wrong. The NTLM restriction was the only special thing.

**Interpretation:** `STATUS_ACCOUNT_RESTRICTION` on NTLM is consistent with membership in **Protected Users** (NTLM blocked for that account), which is typically given to privileged accounts. *Hypothesis: robert.baratheon is a high-privilege account. Confirm once authenticated.* **Finding R5.**

**Detection note:** the spray shows up as failed logons (4625) across many accounts from one source within seconds. The Kerberos retry shows up as 4771 (pre-auth failed).

### Outcome
Unauthenticated paths exhausted (no anonymous enumeration, no AS-REP roastable users, no weak username-as-password creds). **Continue under assumed-breach conditions** with one low-privilege domain user, which is standard practice in internal AD assessments.

---

## Findings summary

| # | Finding | Severity (prelim) | Next use |
|---|---|---|---|
| R1 | LDAP signing not required / channel binding Never | High | NTLM relay → LDAP (RBCD, shadow credentials) |
| R2 | ADCS Web Enrollment (`/certsrv`) over HTTP with NTLM | High | ESC8 relay |
| R3 | Kerberos user enumeration possible (9 valid users) | Medium | AS-REP roast / password spray targets |
| R4 | Unauthenticated host/domain info leak via RDP NTLM info | Low | Recon |
| R5 | Privileged account identifiable through differing NTLM error codes (`STATUS_ACCOUNT_RESTRICTION`) | Low | Target prioritization |
| C1 | SMB signing required, SMBv1 disabled | Control ✅ | Blocks SMB relay to DC |
| C2 | Anonymous SMB/LSA/LDAP enumeration blocked | Control ✅ | Forces Kerberos-based enumeration |
| C3 | Kerberos pre-auth required on all enumerated accounts | Control ✅ | Blocks AS-REP roasting |
| C4 | Password policy not readable anonymously | Control ✅ | Forces conservative (1-attempt) spraying |
| C5 | No accounts using username as password | Control ✅ | |

## Lessons
- The `nmap -Pn` "Host is up" message is meaningless on its own.
- Long commands typed by hand break easily. Use `\` line continuation and quote script arguments.

## Next: Phase 5
Assumed breach: authenticate as one low-privilege user, run authenticated enumeration, then Kerberoast and look at ADCS (ESC1 template seen during the build).
