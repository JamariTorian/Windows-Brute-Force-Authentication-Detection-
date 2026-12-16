# NIST SP 800-53 Rev. 5 alignment

Source: [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final).
This mapping identifies supporting capabilities, not a control implementation
assessment, certification or assertion that production controls are satisfied.

| Control | Name | Lab contribution | Additional production evidence needed |
|---|---|---|---|
| AC-7 | Unsuccessful Logon Attempts | Detects repeated failures | Enforced lockout/rate limit policy and approved exceptions |
| AU-2 | Event Logging | Identifies 4625 as required detection telemetry | Approved audit event selection and review |
| AU-3 | Content of Audit Records | Uses timestamp, event ID, source and target | Sample complete records incl. host, outcome and event identity |
| AU-6 | Audit Record Review, Analysis, and Reporting | Automated correlation and investigation workflow | Operational alert reviews, reporting and dispositions |
| AU-12 | Audit Record Generation | Documents Windows failed-logon audit dependency | Effective audit policy and actual generated log records |
| SI-4 | System Monitoring | Tested synthetic detector and experimental SIEM rules | Live deployment, monitoring coverage and alert fidelity |
| IR-4 | Incident Handling | Response and escalation playbook | Authorized response exercise or incident records |
| CA-7 | Continuous Monitoring | Repeatable tests and proposed scheduled detections | Continuous monitoring strategy, cadence and metrics |
| IA-2 | Identification and Authentication (Organizational Users) | Supports investigation of authentication anomalies | Identity configuration, MFA and access policy evidence |

Only the Python detection and synthetic tests are executed in this project;
the other contributions are documented or proposed and require further evidence.
