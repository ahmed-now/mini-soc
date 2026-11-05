# Mini-SOC Incident Response Playbook

## Alert: SSH brute-force pattern

**Rule:** `SSH-BRUTE-FORCE-001`

### 1. Validate
- Confirm the source IP, time range, and number of failures.
- Check whether the activity is expected (VPN, jump host, vulnerability scanner).
- Review nearby authentication events and affected usernames.

### 2. Scope
- Search adjacent logs for the same source IP.
- Check whether any successful login followed the failures.
- Identify the target host and accounts involved.

### 3. Contain (only with authorization)
- Follow the organization's incident response process.
- Consider temporary blocking or rate limiting only after approval.
- Preserve relevant logs before making changes.

### 4. Recover
- Reset credentials if compromise is confirmed.
- Review SSH access policy; prefer key-based authentication and MFA where supported.
- Validate that monitoring is still working.

### 5. Document
- Record evidence, timestamps, affected assets, actions, and outcome.
- Note false positives and tune detection thresholds.

This playbook is educational. Do not block IPs or change production systems based
only on this tool's alert.
