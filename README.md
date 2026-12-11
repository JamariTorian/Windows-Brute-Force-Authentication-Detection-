# Windows Brute Force Authentication Detection

Defensive SOC lab mapped to [MITRE ATT&CK T1110.001](https://attack.mitre.org/techniques/T1110/001/). Detects five failed Windows logons (4625) from one source against one account in a rolling five-minute window. Alerts are candidates for investigation, not proof of an attack.

## Run locally
Requires Python 3; no external packages.

```sh
python detect.py sample-logs.csv
python -m unittest -v
```

Expected: one alert for labuser at 10:04, six passing tests. All data is synthetic and uses documentation IP addresses.

## Splunk
Import Windows Security logs with failed-logon auditing enabled. Adapt index and field names in detection.spl to your environment. Search over a sufficient lookback and validate against known events before scheduling. Deduplicate overlapping scheduled searches. SPL is supplied as a starter rule and has not been executed in Splunk.

## Investigation
Review logon type, source, target account, event status/substatus, and subsequent successful logons (4624). Correlate endpoint and identity telemetry. Escalate suspicious activity and follow approved containment procedures. Common false positives include stale credentials and user typing errors.

## Limitations
Threshold is illustrative; tune for baseline. This rule does not detect distributed password spraying or all slow attacks. Python emits an alert when the rolling count reaches five, not on every subsequent failure. CSV timestamps must be consistent ISO timestamps. No real attack traffic is generated.
