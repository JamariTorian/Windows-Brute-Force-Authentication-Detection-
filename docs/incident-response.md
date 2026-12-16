# SOC playbook: suspected password guessing

**Trigger:** repeated failed Windows logons (4625) correlated by source and target
account. Suggested starting severity: Medium. The alert is not proof of compromise.

1. **Triage:** create a case; capture rule/version, UTC timestamp, source, qualified
   target account, destination host, count, first/last activity, logon type,
   status/substatus and relevant event record IDs. Verify the underlying records
   are not duplicated and review account privileges and asset criticality.
2. **Investigate:** pivot to Windows 4624 successes from the same source/account
   before and after the alert; correlate account lockout (4740) where available,
   identity sign-in logs, VPN/firewall/EDR telemetry and approved change records.
   Determine whether a shared proxy, stale credential, service or typo explains
   failures. Contact the account owner through approved channels.
3. **Assess:** likely benign if verified expected behavior; suspicious if unexplained,
   elevated account, repeated bursts, unusual source or multiple targets; escalate
   promptly for corroborated unauthorized successful authentication or compromise.
   Document uncertainty rather than equating a 4624 with confirmed compromise.
4. **Respond:** obtain authorization and follow the incident handling process.
   Consider credential reset, session revocation, source restriction or endpoint
   isolation only when justified; weigh shared infrastructure and operational
   impacts. Preserve logs before changes and coordinate with identity/network
   and incident response owners.
5. **Recover:** confirm authorized access is restored, monitor for recurrence,
   document evidence, actions and decisions, and tune rule after approval.

## Case record template

- Case ID / analyst / UTC date:
- Rule / version / severity:
- Source / target account / host / record IDs:
- Failure window and count:
- Corroborating evidence (including any successes):
- Benign explanation considered:
- Disposition (benign / suspicious / confirmed / insufficient evidence):
- Approval / action / owner:
- Recovery checks and follow-up:

Treat genuine event exports as potentially sensitive. Store in an approved
restricted location; do not publish raw identity or network data.
