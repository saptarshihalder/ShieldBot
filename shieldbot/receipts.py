"""Deterministic explanations of locally reported decisions."""
from __future__ import annotations

from .semantic_hasher import Tag

_REASONS = {
    "SNAPSHOT_RERUN_REQUIRED": "The input snapshot changed and the witnessed run must be repeated.",
    "DEADLINE_EXPIRED": "The assessment expired and no effects were staged.",
    "WITHHELD_BY_LOCAL_POLICY": "Local policy withheld the workload's effects.",
    "WITHHELD_BY_JURY": "The advisory jury returned a malicious verdict and effects were withheld.",
    "REVIEW_REQUIRED": "A reviewer must explicitly approve the staged effects.",
    "UNRESOLVED": "The assessment could not establish eligibility for review.",
    "NO_EFFECTS": "The eligible workload had no effects to stage.",
}
_OBSERVATIONS = {
    Tag.WRITES_USER_DOCS: "Observed changes to a protected document.",
    Tag.READS_BROWSER_CREDS: "Observed access to browser credential storage.",
    Tag.READS_SECRET: "Observed access to protected secret material.",
    Tag.TOUCHES_DECOY: "Observed an operation on a registered decoy.",
    Tag.EXTERNAL_NETWORK: "Observed activity classified as external networking.",
    Tag.EXECUTABLE_MEMORY: "Observed executable memory activity.",
    Tag.PROCESS_CONTROL: "Observed a process control operation.",
    Tag.PRIVILEGE_CHANGE: "Observed a privilege-related operation.",
    Tag.INCOMPLETE_TELEMETRY: "The evidence was missing, truncated, or unresolved.",
}


def attach_receipt(report: dict) -> dict:
    state = report["state"]
    evidence = report.get("final_evidence") or report["initial_evidence"]
    tags = evidence["tags"]
    observations = [_OBSERVATIONS[Tag(tag)] for tag in tags]
    if report.get("provenance", {}).get("sensitive_source_to_sink"):
        observations.append("Observed coarse provenance linking a sensitive read to an external sink.")
    report["receipt"] = {
        "schema": "shieldbot-receipt-v1", "decision": state, "gate": report["gate"],
        "summary": _REASONS[state],
        "observations": observations,
        "artifact_plan": report["plan"], "network_plan": report.get("network_plan"),
        "jury": report.get("jury"), "release_proof": report.get("release_proof"),
    }
    return report
