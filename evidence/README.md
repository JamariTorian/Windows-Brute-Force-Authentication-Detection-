# Evidence and provenance

This repository includes synthetic-only test fixtures, using documentation IP
addresses and fictional users, and actual local execution output from those
fixtures. They are not genuine Windows event records, production logs or proof
of a real attack.

- [Local validation output](synthetic-local-validation.txt): Python version,
  test results, sample detector output and basic YAML structure checks.
- [Input fixture](../sample-logs.csv): synthetic.
- [Additional lab fixtures](../additional-detections/events.json): synthetic.

No genuine Windows/EVTX, Splunk or Sentinel evidence has been supplied or
generated. No screenshot has been fabricated. Future authorized lab evidence
must be sanitized, attributed with capture date, source, scenario, redactions and
its SHA-256 before publication. Keep genuine artifacts distinct from synthetic
fixtures, and do not upload sensitive real logs to this public repository.

## AuthGuard risk scoring extension

[December 16, 2026 local risk validation](synthetic-risk-validation.txt)
records the actual risk engine and Streamlit test execution, plus the synthetic
risk report. The EDR and TI inputs in example cases are analyst-attested
synthetic observations, not records sourced from live products.
