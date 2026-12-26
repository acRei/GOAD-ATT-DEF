# Active Directory Attack & Detection Lab — GOAD-Mini

A hands-on lab that **emulates and detects** an Active Directory attack chain end to end. An ordinary domain user is escalated to Domain Administrator by abusing an Active Directory Certificate Services (ADCS) misconfiguration, and every step is paired with the Windows telemetry a defender would use to catch it.

Built on [Orange Cyberdefense's GOAD](https://github.com/Orange-Cyberdefense/GOAD) (GOAD-Mini) on VMware Workstation.

> **Scope / ethics:** Everything here was performed in an isolated, self-hosted lab I built, against machines I own. These techniques are for defensive research and authorized testing only.

---

## TL;DR

| | |
|---|---|
| **Entry** | One low-privilege domain user (weak password) |
| **Escalation** | ADCS **ESC1** — any user requests a login certificate *as Administrator* |
| **Impact** | Domain Admin → DCSync → full domain hash extraction (incl. `krbtgt`) |
| **Defensive output** | Detections mapped to Windows Event IDs + MITRE ATT&CK for each step |

---

## Attack chain

```
jaime.lannister  (Domain Users, password = "cersei")
   │   authenticated enumeration (LDAP, Kerberoast, certipy)
   ▼
ADCS template "ESC1"  (Enrollee Supplies Subject + Client Auth, Domain Users can enroll)
   │   request certificate with UPN = administrator@sevenkingdoms.local
   ▼
administrator.pfx
   │   PKINIT authentication → TGT + NT hash (UnPAC-the-hash)
   ▼
Pass-the-Hash → Domain Admin on the DC
   │   DCSync (replication rights)
   ▼
All domain hashes, including krbtgt  →  full & persistent compromise
```

---

## Environment

| Component | Detail |
|---|---|
| Lab | GOAD-Mini (1 DC: `kingslanding`, domain `sevenkingdoms.local`, Server 2019) |
| DC IP | 192.168.56.10 · CA: `SEVENKINGDOMS-CA` |
| Attacker | Kali Linux, 192.168.56.100 |
| Host | VMware Workstation Pro 25H2 on Windows 11 |
| Tooling | `nmap`, `netexec`, `impacket`, `certipy-ad` |

Full build notes, including the VMware 25H2 / Vagrant utility registry fix and the host-only network setup, are in [`setup/goad-mini-setup-log.md`](setup/goad-mini-setup-log.md).

---

## Walkthrough

### 1. Recon (unauthenticated)
Service scan identified a domain controller; SMB enforced **signing** (no SMB relay to the DC) and **blocked anonymous enumeration**. Kerberos user enumeration (`krb5-enum-users`) confirmed [**9 valid accounts**]( with no credentials — Kerberos answers differently for real vs. fake principals before any password check.

- AS-REP roasting: **none** (all accounts require pre-auth).
- Username-as-password spray (one attempt per account, lockout policy unknown): **no hits**, but `robert.baratheon` returned `STATUS_ACCOUNT_RESTRICTION` instead of the usual logon failure — a tell that the account is in **Protected Users** (later confirmed: Domain Admin).



![badPwdCount incremented to 1 on every sprayed account — the attack visible in the DC's own data](screenshots/badpwd-spray.png)

Full detail: [`walkthrough/phase-4-recon.md`](walkthrough/phase-4-recon.md).

### 2. Initial access (assumed breach)
Unauthenticated paths were exhausted, so testing continued under **assumed-breach** conditions as one low-privilege user — standard internal-assessment practice. The account `jaime.lannister` uses the password `cersei` (another user's first name), a credential a themed spray could realistically recover.

### 3. Privilege escalation — ADCS ESC1
Enumerating certificate templates as jaime (`certipy-ad find -vulnerable`) revealed template **ESC1**:

| Condition | Value | Why it Matters |
|---|---|---|
| Enrollee Supplies Subject | **True** | The requester chooses *who* the certificate is for |
| Client Authentication | **True** | The certificate can be used to log in |
| Manager Approval | False | Nobody reviews the request|
| Enrollment Rights | **Domain Users** | **Any** user can request one |

![certipy flags the ESC1 template as vulnerable](screenshots/esc1-finding.png)

Any domain user can therefore request a login-capable certificate for **any** identity:

```bash
# Request a cert as Administrator
certipy-ad req -u jaime.lannister@sevenkingdoms.local -p 'cersei' \
  -dc-ip 192.168.56.10 -target kingslanding.sevenkingdoms.local \
  -ca SEVENKINGDOMS-CA -template ESC1 -upn administrator@sevenkingdoms.local

# Authenticate with it → TGT + NT hash
certipy-ad auth -pfx administrator.pfx -dc-ip 192.168.56.10

# Prove Domain Admin
nxc smb 192.168.56.10 -u administrator -H <NT hash>   # (Pwn3d!)
```

![Pass-the-hash as Administrator returns Pwn3d! on the domain controller](screenshots/pwned.png)

The CA also exposed **Web Enrollment over HTTP (ESC8)**, and issued a certificate with **no object SID**, showing strong certificate mapping (KB5014754) is not enforced.

### 4. Domain dominance — DCSync
With Domain Admin, `impacket-secretsdump -just-dc` replicated all domain hashes including **krbtgt**, enabling golden-ticket persistence.

Full detail: [`walkthrough/phase-5-initial-access-to-domain-admin.md`](walkthrough/phase-5-initial-access-to-domain-admin.md).

---

## Findings & remediation

| # | Finding | Severity | Fix |
|---|---|---|---|
| F1 | ADCS **ESC1** — Domain Users supply subject on a client-auth template | **Critical** | Disable *Supply in request*, or require manager approval; restrict enrollment |
| F2 | ADCS **ESC8** — Web Enrollment over HTTP w/ NTLM | High | Disable HTTP enrollment; require HTTPS + EPA; disable NTLM on the CA |
| F3 | Strong certificate mapping not enforced (cert w/o SID accepted) | High | Patch + set `StrongCertificateBindingEnforcement = 2` |
| F4 | Weak password (user's name as another's password) | High | Banned-word password policy; MFA |
| F5 | DA → DCSync → full hash extraction incl. krbtgt | Critical | Tier-0 isolation; **rotate krbtgt twice**; monitor replication |

**Controls that held:** SMB signing required (no relay to DC), anonymous enumeration blocked, Kerberos pre-auth enforced, no Kerberoastable accounts, no creds in object descriptions.

---

## Detection (in progress)

Each attack maps to defensive telemetry on the DC. Detection engineering is the next phase of this project.

| Attack | ATT&CK | Signal |
|---|---|---|
| Password spray | T1110.003 | 4625 across many accounts, one source; `badPwdCount` 0→1 cluster |
| Kerberos user enum | T1087.002 | 4768/4771 failure burst, one source |
| ESC1 cert request | T1649 | CA 4886/4887 — requester ≠ certificate subject |
| PKINIT logon | T1550.003 | 4768 with certificate fields populated |
| Pass-the-Hash | T1550.002 | 4624 type 3, NTLM, from attacker IP |
| DCSync | T1003.006 | 4662 w/ replication GUIDs from non-DC source |

> Detection rules (Sigma + SPL/KQL), validated against the captured attack telemetry, are being added under `detections/`.

---

## Repository layout

```
.
├── README.md
├── setup/        # build + troubleshooting log
├── walkthrough/  # per-phase attack writeups
├── detections/   # Sigma / SPL / KQL rules (coming)
└── recon/        # sanitized scan output
```

*`loot/` (hashes, tickets, certificates) is gitignored and never published.*
