"""Streamlit interface for analyst-attested AuthGuard risk assessment."""
import csv
import json
from pathlib import Path

import streamlit as st

from detect import detect
from risk_engine import DEFAULT_WEIGHTS, INDICATORS, Evidence, State, assess, load_case

st.set_page_config(page_title="AuthGuard | Risk Assessment", page_icon="🛡️", layout="wide")

STATES = ["Unknown", "Absent", "Present"]
EXAMPLE = Path(__file__).with_name("examples") / "synthetic-risk-case.json"


def populate(findings=None, weights=None, provenance="Manual assessment — no telemetry connected"):
    findings = findings or {}
    weights = weights or DEFAULT_WEIGHTS
    for indicator in INDICATORS:
        entry = findings.get(indicator.key, Evidence())
        st.session_state[f"state_{indicator.key}"] = entry.state.value.title()
        st.session_state[f"ref_{indicator.key}"] = entry.reference
        st.session_state[f"weight_{indicator.key}"] = abs(weights[indicator.key])
    st.session_state["provenance"] = provenance


def load_demo():
    findings, weights = load_case(json.loads(EXAMPLE.read_text(encoding="utf-8")))
    populate(findings, weights, "Synthetic example loaded — edits are analyst-entered")


def load_detector_sample():
    # Real execution against the repository's explicitly synthetic fixture.
    with Path(__file__).with_name("sample-logs.csv").open(newline="", encoding="utf-8") as file:
        alerts = detect(csv.DictReader(file))
    if not alerts:
        populate(provenance="Synthetic detector sample: no alert")
        return
    alert = alerts[0]
    reference = f"SYNTH-CSV:{alert['timestamp']}:{alert['src_ip']}:{alert['user']}"
    populate({"repeated_failures": Evidence(State.PRESENT, reference)},
             provenance="Synthetic CSV detected by detect.py — other indicators unknown")


if "provenance" not in st.session_state:
    populate()

st.title("🛡️ AuthGuard")
st.caption("Authentication risk assessment · SOC investigation prioritization")
st.info("Experimental offline scoring. This is not a probability of compromise or automated response.")

with st.sidebar:
    st.header("Assessment setup")
    st.button("Load synthetic example", on_click=load_demo, key="demo")
    st.button("Run existing detector sample", on_click=load_detector_sample, key="detector_sample")
    st.button("Reset assessment", on_click=populate, key="reset")
    uploaded = st.file_uploader("Import normalized case JSON", type=["json"], key="case_file")
    if st.button("Apply imported case", disabled=uploaded is None, key="import_case"):
        try:
            if uploaded.size > 1_000_000:
                raise ValueError("Case file must be 1 MB or smaller")
            findings, weights = load_case(json.loads(uploaded.getvalue()))
            populate(findings, weights, "Imported analyst-attested case — provenance not independently verified")
        except (ValueError, TypeError, UnicodeError) as exc:
            st.error(f"Import rejected: {exc}")
    st.divider()
    st.caption("Configure indicator points. A legitimate-activity weight is a deduction; escalation overrides remain fixed.")
    weights = {}
    for item in INDICATORS:
        sign = -1 if item.weight < 0 else 1
        weights[item.key] = sign * st.number_input(
            item.label, min_value=0, max_value=100, step=5, key=f"weight_{item.key}"
        )
    st.caption("No vendor APIs, credentials or network enrichment are used.")

st.caption(st.session_state["provenance"])
left, right = st.columns([3, 2], gap="large")
evidence = {}
errors = []
with left:
    st.subheader("Evidence review")
    st.caption("Present or Absent requires a reference. Reuse the same observation ID when findings rely on the same evidence.")
    for category in ("Authentication", "Identity", "Threat intelligence", "Endpoint", "Mitigation"):
        st.markdown(f"**{category}**")
        for item in (i for i in INDICATORS if i.category == category):
            status_col, ref_col = st.columns([2, 2])
            with status_col:
                selected = st.selectbox(item.label, STATES, key=f"state_{item.key}")
            with ref_col:
                ref = st.text_input(
                    f"Evidence reference — {item.label}", placeholder="Case / event reference",
                    key=f"ref_{item.key}", disabled=selected == "Unknown", label_visibility="visible"
                )
            try:
                state = State(selected.lower())
                evidence[item.key] = Evidence(state, "" if state == State.UNKNOWN else ref)
            except ValueError:
                errors.append(item.label)
        st.divider()

with right:
    st.subheader("Risk assessment")
    if errors:
        st.warning("Complete evidence references before scoring: " + "; ".join(errors))
    else:
        result = assess(evidence, weights)
        metrics = st.columns(2)
        metrics[0].metric("Risk score", f"{result.score}/100")
        metrics[1].metric("Priority", result.priority)
        st.progress(result.score / 100)
        if result.severity in ("Critical", "High"):
            st.error(f"{result.severity} risk")
        elif result.severity == "Medium":
            st.warning("Medium risk")
        else:
            st.info(f"{result.severity} risk")
        st.metric("Evidence reviewed", f"{result.evidence_coverage}/9")
        if result.override:
            st.error(result.override)
        if result.unknown:
            st.warning("Evidence gaps: " + "; ".join(result.unknown))
        st.markdown("**Recommended analyst action**")
        st.write(result.recommendation)
        st.markdown("**Scoring breakdown**")
        st.dataframe([
            {"Indicator": row.label, "State": row.state.value, "Configured": row.weight,
             "Applied": row.applied, "Reason": row.reason} for row in result.contributions
        ], hide_index=True)
        report = f"Input provenance: {st.session_state['provenance']}\n" + result.report()
        with st.expander("Copyable assessment report", expanded=True):
            st.caption("Use the copy control in the report or download a text copy.")
            st.code(report, language=None)
            st.download_button("Download assessment report", report, "authguard-assessment.txt",
                               mime="text/plain", key="download_report")
st.caption("Authorized defensive use only. Do not enter passwords, secrets or personal identifiers in a public deployment.")
