# SIEM deployment and validation guide

## Prerequisites

Use authorized Windows Security telemetry with failed logon auditing enabled. Verify
4625 and 4624 event collection, timestamps, retention, collector health and field
extraction. Deduplicate repeated forwarded records using computer/channel/record
identity where available. Normalize IPs and domain-qualified target identities
before correlation; none of the SIEM templates fully replicates Python's IP
canonicalization. Shared accounts and local users require domain/host distinction.

## Splunk SPL

- Adapt the `windows` index, EventCode field and extracted identity fields.
- Validate that user refers to the *target*, not subject; prefer a normalized
  domain-qualified target account where available.
- Search at least five minutes before the reporting interval. Sort by ascending
  event time before streamstats. The template returns failures=5 as a starter
  crossing rule; independently test exact time boundaries, tied timestamps and
  streamstats limits against your Splunk version and data volume.
- Schedule only after testing; use a final reporting interval and suppression or
  deduplication keyed by source/account/trigger event across overlapping searches.

## Microsoft Sentinel KQL

- Requires the SecurityEvent table and populated TargetAccount, IpAddress,
  TimeGenerated, EventID columns. Confirm target account, domain, and event IDs.
- The template looks back 15 minutes and reports candidates ending in the last
  5 minutes, using inclusive rolling windows. It returns all qualifying
  timestamps, including sustained failures, rather than crossing-only alerts.
- Join cost grows for high-volume source/account pairs. Benchmark before
  scheduling, select a suitable lookback and adjust for ingestion delays. Group
  repeated matches into incidents; map IP and account entities after validation.

## Sigma

The multi-document YAML includes a 4625 base rule and event_count correlation.
Convert using a backend supporting Sigma event_count correlation. Configure the
Windows Security field mapping; extend grouping with TargetDomainName where
required. Backend window semantics (sliding vs fixed), case normalization,
missing fields, and repeated alerts vary. Validate converted query rather than
assuming exact parity with Python. Local YAML syntax and reference checks do
not establish backend compatibility.

## Acceptance matrix

| Scenario | Expected Python | SIEM validation |
|---|---|---|
| 5 failures, same source and account, within 5 minutes | Candidate | Must match |
| 4 failures | None | Must not match |
| 5 failures spread beyond 5 minutes | None | Must not match |
| Fifth at exact 5-minute boundary | Candidate | Verify window semantics |
| Failures split across source or account | None | Verify grouping |
| 4624 only | None | Must not match |
| 6+ continuous failures | One initial candidate | Verify dedup/suppression |
| Quiet period then another burst | New candidate | Verify re-arm |
| IPv4-mapped IPv6 or account case differences | Canonicalized | Validate normalization |
| Invalid or absent identity | Excluded | Validate extraction/filtering |

Record rule version, query, dataset, actual vs expected, time zone and reviewer.
Do not activate response automation from these experimental rules alone.

References: [Microsoft SecurityEvent schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent),
[Sigma correlation specification](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html),
[Splunk streamstats](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.4/search-commands/streamstats),
[MITRE T1110.001](https://attack.mitre.org/techniques/T1110/001/).
