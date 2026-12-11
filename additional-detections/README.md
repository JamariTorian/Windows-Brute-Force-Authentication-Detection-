# Four defensive SOC detection labs

Python 3, standard library only. From this directory run:

    python detect.py
    python -m unittest -v

Expected: four investigation alerts (events 1, 3, 5, 7); eight sample assertions. Synthetic data only.

| Lab | Telemetry | MITRE ATT&CK | Investigation |
|---|---|---|---|
| PowerShell | Script block 4104 | T1059.001 | Review script, parent process, signer and user |
| LSASS access | Sysmon 10 | T1003.001 | Review source process, access rights, signature and endpoint context |
| Phishing | Normalized email metadata | T1566 | Review headers, authentication results and attachments without opening them |
| Local account creation | Security 4720 | T1136.001 | Verify change approval, creator and group memberships |

These are heuristic lab rules, not proof of compromise. Legitimate administration, security software and mailing services can trigger alerts. Local/approved fields require enrichment; email domains require header parsing upstream. Sysmon process access and PowerShell logging must be configured in a real environment. No credential dumping, phishing delivery or attack execution is performed. Tune and validate against real authorized telemetry before deployment.
