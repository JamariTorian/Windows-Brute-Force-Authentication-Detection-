# Windows Brute Force Authentication Detection

[![SOC Detection CI](https://github.com/JamariTorian/Windows-Brute-Force-Authentication-Detection-/actions/workflows/soc-detection-ci.yml/badge.svg)](https://github.com/JamariTorian/Windows-Brute-Force-Authentication-Detection-/actions/workflows/soc-detection-ci.yml)

**Jamari Torian | Detection Engineering • SOC Operations • Python • Splunk • Microsoft Sentinel**

**AuthGuard extension:** interactive authentication risk scoring and evidence-aware incident prioritization.

A defensive security operations lab that identifies potential password guessing by correlating Windows failed logons (Event ID 4625). Alerts are investigation candidates, not evidence of compromise. No real attack traffic is generated.

## Architecture

```mermaid
flowchart LR
    A[Windows Security telemetry] --> B[Normalized synthetic CSV]
    B --> C[Python rolling-window detector]
    C --> D[Investigation alert]
    D --> G[AuthGuard risk assessment]
    G --> E
    D --> E[SOC triage and response]
    A -. deployment template .-> F[Splunk / Sentinel / Sigma]
    F -. candidate alert .-> E
```

## Detection specification

| Parameter | Default |
|---|---|
| MITRE ATT&CK | [T1110.001: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) / Credential Access |
| Event | 4625 — failed account logon |
| Correlation key | Source IP + target account |
| Threshold | 5 failures in a rolling 5-minute interval, inclusive |
| Python alert behavior | Emit at each upward threshold crossing; re-arm after the count drops below threshold |
| Suggested severity | Medium; escalate based on corroborating evidence |

Python normalizes IP addresses (including IPv4-mapped IPv6), treats Windows account names case-insensitively, orders events by UTC timestamp, rejects invalid relevant timestamps, and skips unavailable source/account identifiers. Successful logons do not contribute to this failure counter.

## Run locally

Python 3.11–3.13 targeted by CI; core detector and risk scoring have no runtime dependencies. Dashboard dependencies are optional.

```sh
python detect.py sample-logs.csv
python detect.py sample-logs.csv --threshold 5 --window-minutes 5 --json
python -m unittest -v
```

Expected sample: one alert for `labuser` from `192.0.2.10` at 10:04 UTC (January 1, 2026). The original six tests are retained and expanded to 21. See [validation evidence](evidence/README.md).

Input CSV columns: `timestamp,event_id,src_ip,user`. Use ISO 8601 timestamps; offset-free values are assumed UTC for this lab. For real exports, normalize account domain (e.g. DOMAIN\\user) and use explicit UTC offsets. Input is loaded into memory and sorted; identical rows count as separate events. Deduplicate by source event identity upstream.

## AuthGuard — authentication risk assessment

The independent [risk engine](risk_engine.py) scores nine configurable
indicators from 0–100, reports five severity classes and P1–P4 investigation
priorities, tracks evidence gaps, avoids overlapping observations, and
enforces a Critical escalation floor when a success-after-failure finding is
independently corroborated by incident-related TI/EDR evidence. Risk
reductions require independently documented legitimate activity.

```sh
python risk_engine.py examples/synthetic-risk-case.json
python -m unittest -v test_risk_engine
```

Run the interactive Streamlit dashboard locally:

```sh
python -m pip install -r requirements-dashboard.txt
python -m streamlit run dashboard.py --server.address 127.0.0.1
```

Load the existing synthetic detector sample (20/100, Low, one indicator
reviewed), load a synthetic corroborated case (80/100, Critical, seven
indicators reviewed), or review your own normalized case JSON. Customize
weights, record evidence references, and copy or download a report.
All uploaded case evidence is analyst-attested; no external threat
intelligence or EDR API is connected. This is a heuristic, not a calibrated
probability or production response policy.

[Risk model and evidence contract](docs/risk-scoring.md) ·
[Risk validation output](evidence/synthetic-risk-validation.txt)

## SIEM detection content

| Platform | Rule | Status |
|---|---|---|
| Python | [detect.py](detect.py) | Locally tested on synthetic fixtures |
| Splunk | [detection.spl](detection.spl) | Experimental SPL; live execution pending |
| Microsoft Sentinel | [brute-force.kql](detections/sentinel/brute-force.kql) | Experimental KQL; live execution pending |
| Sigma | [base + correlation rules](detections/sigma/windows_failed_logon.yml) | YAML syntax checked; backend conversion pending |

Read the [SIEM deployment and validation guide](docs/siem-validation.md) before scheduling searches. Sigma and KQL may return sustained matches; they do not promise Python's exact threshold-crossing suppression.

## SOC investigation and response

1. Validate source, target account, event timestamps and failed-logon count.
2. Examine event status/substatus, logon type, host, account privileges and historical baseline.
3. Correlate subsequent 4624 successful logons, endpoint, network and identity telemetry.
4. Determine whether stale credentials or legitimate user activity explain the alert.
5. Escalate suspected malicious activity and follow authorized containment procedures.

See the [incident response playbook](docs/incident-response.md) and [NIST SP 800-53 Rev. 5 control mapping](docs/nist-control-mapping.md).

## Testing and evidence

- Synthetic [CSV](sample-logs.csv) uses documentation IP addresses.
- [Automated tests](test_detect.py) cover sorting, exact time boundaries, independent correlation keys, suppression, configurable parameters, normalization and error handling.
- [Risk engine tests](test_risk_engine.py) and [Streamlit UI tests](test_dashboard.py) verify scoring, evidence gaps, overlaps, override, reports and controls.
- [GitHub Actions](.github/workflows/soc-detection-ci.yml) tests Python 3.11, 3.12 and 3.13, including the existing additional labs, and a separate Python 3.12 dashboard test job; the live badge reflects GitHub's latest workflow state.
- Original [four additional defensive detections](additional-detections/README.md) are preserved.
- [Evidence](evidence/README.md) differentiates locally executed synthetic tests from genuine lab telemetry.

## Limitations and tuning

Five failures in five minutes is illustrative, not a production baseline. Stale credentials, password typos, service accounts and shared IPs may generate false positives. Distributed password spraying, low-and-slow guessing, offline cracking and authentication methods not producing 4625 can be missed. Account aliases and shared network egress may require additional enrichment. No automated containment is performed. Production ingestion, field mappings, duplication, retention and alert suppression need validation.

## Author

**Jamari Torian** — IT Professional | Cybersecurity Practitioner | CCSJP

For defensive education, authorized monitoring and detection engineering only.
