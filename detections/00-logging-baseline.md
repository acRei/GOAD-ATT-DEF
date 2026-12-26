# Detection Phase — Logging Baseline & Signals

**Date:** Dec 23, 2026
**DC:** kingslanding (192.168.56.10) · **SIEM:** Wazuh on Ubuntu VM

## Finding D0: ADCS auditing was disabled by default
On the default GOAD build, the Security log recorded logons and Kerberos, but **not** certificate-service events. The ESC1 attack — the critical step — produced **no 4886/4887 events** until auditing was explicitly enabled.

> Lesson: you can't detect what you don't log. The highest-impact attack in the chain was invisible to a default-configured DC.

**Remediation applied (on the CA):**
```
certutil -setreg CA\AuditFilter 127          # audit all CA event types
auditpol /set /subcategory:"Certification Services" /success:enable /failure:enable
Restart-Service certsvc
```
Both the CA registry filter and the audit-policy subcategory are required; either alone is insufficient.

## Baseline: what each attack produced

| Attack | Event ID(s) | Logged by default? | Notes |
|---|---|---|---|
| Password spray | 4625 | ✅ Yes (13) | failed logons across accounts |
| Kerberos enum / PKINIT | 4768 | ✅ Yes (20) | TGT requests; PKINIT populates cert fields |
| Pass-the-Hash | 4624 | ✅ Yes (20) | type 3, NTLM |
| DCSync | 4662 | ✅ Yes (capped @50) | replication GUIDs present (1131f6aa / 1131f6ad) — noisy, needs filtering |
| **ESC1 cert request** | **4886 / 4887** | ❌ **No — had to enable** | now captured after remediation |

## Signal D1: ESC1 abuse (the primary detection)
Captured 4886 (request received) + 4887 (certificate issued):

```
Request ID: 4
Requester:  SEVENKINGDOMS\jaime.lannister
Subject:    CN=Jaime.lannister
Attributes: CertificateTemplate:ESC1
SAN:        upn=administrator@sevenkingdoms.local
```

**Detection logic:** alert when a 4886/4887 event's **SAN UPN does not match the requester**, i.e. a user requests a certificate for a *different* principal. Strong-signal variant: SAN UPN names a privileged account (administrator, krbtgt, *admin groups*) while the requester is not that account.

**Tuning:** legitimate auto-enrollment has SAN == requester, so the mismatch is low-false-positive. Enrollment agents are a known exception to whitelist.

## Signal D2: DCSync
4662 with replication extended-rights GUIDs (`1131f6aa-...`, `1131f6ad-...`) from a source account/host that is **not a domain controller**. Raw 4662 is high-volume; the rule must filter on the replication GUIDs *and* exclude legitimate DC machine accounts.

## Signal D3: Password spray
Many 4625 (or 4771) across **distinct** target accounts from a **single** source within a short window. Correlate by source + unique-account-count threshold.

## Next
- Author Wazuh rules for D1–D3, validate against this captured telemetry.
- ESC1 (D1) is the priority: it has no built-in rule, so the custom detection is the core deliverable.
