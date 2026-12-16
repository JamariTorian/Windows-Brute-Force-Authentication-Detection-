# AuthGuard risk scoring model

**Purpose:** prioritize a single authentication investigation with explicit
evidence and explainable, analyst-configurable scores. This is an experimental
heuristic, not a probability of compromise, a live TI/EDR feed or a substitute
for an incident responder.

| Indicator key | Default points | Evidence expectation |
|---|---:|---|
| repeated_failures | +20 | Validated 4625 threshold alert |
| success_after_failures | +30 | Correlated 4624 for the same account/source; investigate legitimacy |
| multiple_accounts | +15 | Distinct accounts targeted in the incident |
| privileged_account | +25 | Verified IAM or directory privilege context |
| suspicious_mfa | +15 | Independently reviewed anomalous MFA activity |
| unusual_source | +15 | Source deviation from a verified baseline |
| malicious_ip | +25 | Relevant, current threat intelligence match; validate source, timestamp and context |
| edr_alert | +20 | Independent endpoint alert tied to the same incident |
| verified_legitimate | -20 | Independent documented verification of authorized activity |

Positive weights can be 0–100; mitigation weight -100–0. Changing weights
does not change the escalation override or severity bands. Evidence is
**present**, **absent** (reviewed and not observed), or **unknown** (not
evaluated). Missing records are not negative evidence. Both present and absent
require a nonempty observation reference. Use a scoped observation identifier,
not a product name; references are analyst assertions, not verified signatures.

## Overlap and safeguards

- Repeated failures and successful login following failures are one
  authentication-chain group; unusual source and malicious IP are one source
  group. Only the highest weighted positive indicator per group counts.
- Positive indicators sharing a case-insensitive reference are merged
  transitively with these groups; only the highest weight per component counts.
  Different references alone do not establish true independence: analysts must
  identify shared underlying observations consistently and verify correlation.
- Legitimate activity deducts points only when independently documented and
  not superseded by the override. A duplicate reference blocks the deduction.
- A success-after-failure finding plus independent incident-related EDR or
  malicious-IP evidence disables the legitimate-activity deduction and sets a
  Critical minimum score of 80. This is an investigation priority, not confirmed
  compromise. It remains in force even when configured weights are zero.
- Scores are clamped to 0–100. Evidence coverage counts reviewed indicators,
  including absent; low coverage is an evidence gap and never automatic clearance.

| Score | Severity | Priority |
|---|---|---|
| 0–14 | Informational | P4 |
| 15–34 | Low | P4 |
| 35–59 | Medium | P3 |
| 60–79 | High | P2 |
| 80–100 | Critical | P1 |

## Evidence integration

The standard-library CLI accepts a JSON object with optional weights and an
evidence mapping keyed by the indicator names above. Each entry contains
state and, for present/absent, a reference. Example:

```json
{
  "evidence": {
    "repeated_failures": {"state": "present", "reference": "AUTH-4625-case-observation-1"},
    "edr_alert": {"state": "unknown"},
    "malicious_ip": {"state": "absent", "reference": "TI-review-2"}
  },
  "weights": {"repeated_failures": 25}
}
```

Omitted evidence remains unknown. The dashboard imports this same contract
or allows manual analyst entry. TI and EDR are normalized evidence inputs:
there are no live connectors or automatic enrichment. Verify timestamps,
tenant/account/host association, indicator relevance, confidence, and evidence
identity upstream. Do not use stale or uncorrelated threat indicators.
The dashboard can also execute the existing synthetic detector, populating
only the repeated-failure indicator from its actual output.

## Validation and production gaps

The example JSON is wholly synthetic and deliberately exercises the override,
including an independently documented benign flag that cannot reduce Critical
priority. The original CSV fixture remains unchanged. Unit and UI tests cover
score boundaries, configuration, unknown/absent, shared evidence, override,
reports, error handling and dashboard interaction. No real victim data or
credentials are used.

Before production, calibrate weights with historical labeled incidents,
measure false-positive and false-negative rates, ensure robust evidence
identity and correlation, add trusted authenticated TI/EDR adapters,
access controls, audit trails, retention and reviewer approval. Reassess
severity policy with incident-response owners. The tool neither verifies
analyst assertions nor performs containment.
