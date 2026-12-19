# SOC Triage Report

**Generated:** 2026-12-19 00:13:22
**Log source:** `data/sample_auth.log`
**Total alerts:** 4

## Summary

| Severity | Type | Source IP | Location |
|---|---|---|---|
| CRITICAL | Possible Compromise | `185.220.101.4` | N/A, N/A |
| HIGH | Credential Stuffing | `198.51.100.77` | N/A, N/A |
| MEDIUM | Brute Force | `185.220.101.4` | N/A, N/A |
| MEDIUM | Brute Force | `203.0.113.45` | N/A, N/A |

## Detailed Findings

## [CRITICAL] Possible Compromise — `185.220.101.4`

- **MITRE ATT&CK:** T1110 - Brute Force (successful)
- **Account compromised:** root
- **Failed attempts before success:** 14
- **Successful login time:** 2026-01-15 17:40:33
- **Location:** N/A, N/A, N/A
- **Organization/ISP:** N/A
- **Recommended action:** IMMEDIATE ACTION: Disable the compromised account. Force password reset. Review session/command history for the account. Block source IP. Escalate to incident response.

## [HIGH] Credential Stuffing — `198.51.100.77`

- **MITRE ATT&CK:** T1110.004 - Credential Stuffing
- **Unique usernames tried:** 10
- **Total attempts:** 10
- **Location:** N/A, N/A, N/A
- **Organization/ISP:** N/A
- **Recommended action:** Block source IP. Force password resets for all targeted accounts. Strongly recommend enabling MFA.

## [MEDIUM] Brute Force — `185.220.101.4`

- **MITRE ATT&CK:** T1110.001 - Password Guessing
- **Failed attempts:** 14 within 5 minute(s)
- **Usernames targeted:** 1
- **Location:** N/A, N/A, N/A
- **Organization/ISP:** N/A
- **Recommended action:** Block source IP at firewall/edge. Monitor for continued attempts. Consider enabling account lockout after N failed attempts.

## [MEDIUM] Brute Force — `203.0.113.45`

- **MITRE ATT&CK:** T1110.001 - Password Guessing
- **Failed attempts:** 25 within 5 minute(s)
- **Usernames targeted:** 1
- **Location:** N/A, N/A, N/A
- **Organization/ISP:** N/A
- **Recommended action:** Block source IP at firewall/edge. Monitor for continued attempts. Consider enabling account lockout after N failed attempts.
