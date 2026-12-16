"""AuthGuard: explainable, offline incident prioritization (no network calls)."""
import argparse
import json
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class State(str, Enum):
    UNKNOWN = "unknown"
    ABSENT = "absent"
    PRESENT = "present"


@dataclass(frozen=True)
class Indicator:
    key: str
    label: str
    weight: int
    category: str
    overlap: str = ""


INDICATORS = (
    Indicator("repeated_failures", "Repeated authentication failures", 20, "Authentication", "auth_chain"),
    Indicator("success_after_failures", "Successful login after failures", 30, "Authentication", "auth_chain"),
    Indicator("multiple_accounts", "Multiple accounts targeted", 15, "Authentication"),
    Indicator("privileged_account", "Privileged account targeted", 25, "Identity"),
    Indicator("suspicious_mfa", "Suspicious MFA activity", 15, "Identity"),
    Indicator("unusual_source", "Unusual source IP", 15, "Threat intelligence", "source_reputation"),
    Indicator("malicious_ip", "Threat intelligence: malicious IP match", 25, "Threat intelligence", "source_reputation"),
    Indicator("edr_alert", "Correlated EDR alert", 20, "Endpoint"),
    Indicator("verified_legitimate", "Verified legitimate activity", -20, "Mitigation"),
)
KEYS = {item.key for item in INDICATORS}
DEFAULT_WEIGHTS = {item.key: item.weight for item in INDICATORS}


@dataclass(frozen=True)
class Evidence:
    state: State = State.UNKNOWN
    reference: str = ""

    def __post_init__(self):
        if not isinstance(self.state, State):
            raise ValueError("Evidence state must be a State")
        if not isinstance(self.reference, str):
            raise ValueError("Evidence reference must be text")
        ref = self.reference.strip()
        if self.state != State.UNKNOWN and not ref:
            raise ValueError("Present or absent findings require an evidence reference")
        if self.state == State.UNKNOWN and ref:
            raise ValueError("Unknown findings cannot have an evidence reference")
        object.__setattr__(self, "reference", ref)


@dataclass(frozen=True)
class Contribution:
    key: str
    label: str
    state: State
    reference: str
    weight: int
    applied: int
    reason: str


@dataclass(frozen=True)
class Assessment:
    score: int
    raw_score: int
    severity: str
    priority: str
    recommendation: str
    override: str
    contributions: tuple[Contribution, ...]
    unknown: tuple[str, ...]

    @property
    def evidence_coverage(self):
        return len(INDICATORS) - len(self.unknown)

    def report(self):
        lines = [
            "AUTHGUARD | Authentication risk assessment",
            "Experimental heuristic; investigation candidate, not confirmed compromise.",
            f"Risk score: {self.score}/100 | {self.severity} | {self.priority}",
            f"Raw applied points: {self.raw_score}",
            f"Evidence coverage: {self.evidence_coverage}/{len(INDICATORS)} indicators reviewed",
            f"Escalation override: {self.override or 'None'}",
            "",
            "EVIDENCE AND SCORE BREAKDOWN",
        ]
        for row in self.contributions:
            lines.append(
                f"- {row.label}: {row.state.value.upper()} | reference: "
                f"{row.reference or 'not available'} | configured {row.weight:+d}; "
                f"applied {row.applied:+d} | {row.reason}"
            )
        lines += ["", "Unknown evidence: " + (", ".join(self.unknown) or "None"),
                  "Recommended analyst action: " + self.recommendation,
                  "Validate evidence and obtain authorization before containment."]
        return "\n".join(lines) + "\n"


def validate_weights(weights=None):
    result = dict(DEFAULT_WEIGHTS)
    if weights is not None:
        if not isinstance(weights, dict) or set(weights) - KEYS:
            raise ValueError("Weights must be a mapping of known indicator keys")
        result.update(weights)
    for key, value in result.items():
        low, high = (-100, 0) if key == "verified_legitimate" else (0, 100)
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"{key} weight must be an integer from {low} to {high}")
    return result


def classify(score):
    if score >= 80:
        return "Critical", "P1", "Escalate immediately to incident response; preserve evidence and assess authorized containment."
    if score >= 60:
        return "High", "P2", "Prioritize SOC investigation; correlate identity, endpoint and network telemetry."
    if score >= 35:
        return "Medium", "P3", "Perform detailed triage; review logon activity, privileges and source reputation."
    if score >= 15:
        return "Low", "P4", "Review for legitimate errors and recurring authentication failures."
    return "Informational", "P4", "Record and monitor; collect missing evidence before closing."


def assess(evidence=None, weights=None):
    """Score one incident. Missing evidence is UNKNOWN, not a negative finding.

    Positive indicators in fixed overlap groups or sharing the same analyst-
    supplied evidence reference form connected components. Only the highest
    configured weight per component is counted. References should identify
    the same observation, not arbitrary tool names.
    """
    evidence = {} if evidence is None else evidence
    if not isinstance(evidence, dict) or set(evidence) - KEYS:
        raise ValueError("Evidence must be a mapping of known indicator keys")
    if any(not isinstance(x, Evidence) for x in evidence.values()):
        raise ValueError("Evidence values must be Evidence objects")
    weights = validate_weights(weights)
    findings = {i.key: evidence.get(i.key, Evidence()) for i in INDICATORS}
    positive = [i for i in INDICATORS if i.weight > 0 and findings[i.key].state == State.PRESENT]

    # Transitive overlap, including duplicate source observations across categories.
    parent = {i.key: i.key for i in positive}

    def root(key):
        while parent[key] != key:
            key = parent[key]
        return key

    for n, left in enumerate(positive):
        for right in positive[n + 1:]:
            if ((left.overlap and left.overlap == right.overlap)
                    or findings[left.key].reference.casefold() == findings[right.key].reference.casefold()):
                parent[root(right.key)] = root(left.key)
    groups = {}
    for i in positive:
        groups.setdefault(root(i.key), []).append(i)
    winners = {}
    for members in groups.values():
        winner = max(members, key=lambda i: weights[i.key])
        for i in members:
            winners[i.key] = winner.key

    # Analyst-attested success plus independent, incident-related corroboration.
    # Not eligible if the evidence has been joined by overlap/duplicate identity.
    override = ""
    if "success_after_failures" in parent:
        independent = [key for key in ("edr_alert", "malicious_ip")
                       if key in parent and root(key) != root("success_after_failures")]
        if independent:
            override = "Successful logon after failures with independent " + " and ".join(
                "EDR corroboration" if key == "edr_alert" else "malicious-IP corroboration"
                for key in independent
            ) + "; Critical floor (80), mitigation reduction disabled."

    rows = []
    for i in INDICATORS:
        finding = findings[i.key]
        amount = 0
        if finding.state == State.UNKNOWN:
            reason = "Not evaluated; no points, evidence gap"
        elif finding.state == State.ABSENT:
            reason = "Reviewed and not observed"
        elif i.key == "verified_legitimate":
            # The negative indication must be independently documented.
            duplicate = any(finding.reference.casefold() == findings[p.key].reference.casefold() for p in positive)
            if override:
                reason = "Reduction blocked by escalation override"
            elif duplicate:
                reason = "Reduction blocked: reference overlaps positive evidence"
            else:
                amount = weights[i.key]
                reason = "Independently documented legitimate activity"
        elif winners[i.key] != i.key:
            reason = f"Overlapping indicator; counted via {winners[i.key]}"
        else:
            amount = weights[i.key]
            reason = "Counted"
        rows.append(Contribution(i.key, i.label, finding.state, finding.reference,
                                 weights[i.key], amount, reason))
    raw = sum(row.applied for row in rows)
    score = max(0, min(100, raw))
    if override:
        score = max(80, score)
    severity, priority, recommendation = classify(score)
    unknown = tuple(i.label for i in INDICATORS if findings[i.key].state == State.UNKNOWN)
    if unknown:
        recommendation += " Obtain missing evidence; a low score is not a clearance."
    return Assessment(score, raw, severity, priority, recommendation, override, tuple(rows), unknown)


def load_case(data):
    """Parse normalized, analyst-attested JSON findings (including TI and EDR)."""
    if not isinstance(data, dict) or set(data) - {"evidence", "weights"}:
        raise ValueError("Case must contain evidence and optional weights")
    entries = data.get("evidence", {})
    if not isinstance(entries, dict) or set(entries) - KEYS:
        raise ValueError("Unknown evidence keys or invalid evidence mapping")
    findings = {}
    for key, item in entries.items():
        if not isinstance(item, dict) or set(item) - {"state", "reference"}:
            raise ValueError(f"Invalid evidence object: {key}")
        findings[key] = Evidence(State(item.get("state", "unknown")), item.get("reference", ""))
    return findings, validate_weights(data.get("weights"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", type=Path, help="Normalized JSON assessment input")
    args = parser.parse_args()
    try:
        findings, weights = load_case(json.loads(args.case.read_text(encoding="utf-8")))
        print(assess(findings, weights).report(), end="")
    except (OSError, ValueError, TypeError) as exc:
        parser.exit(2, f"Error: {exc}\n")


if __name__ == "__main__":
    main()
