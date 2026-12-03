#!/usr/bin/env python3
"""Is the catalog checked against the newest standards? Run it monthly (it needs the network).

    python scripts/check_standards.py

Reads MITRE ATLAS's public changelog and data file and the MCP specification's
latest revision, and compares them with ``hactu8/techniques.py``. Exit code: 0 up
to date, 1 something moved on (it prints what), 2 a source could not be read.
OWASP and NIST lists have no machine-readable release to compare; their read
dates are printed so a person can check.
"""

from __future__ import annotations

import re
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hactu8 import techniques  # noqa: E402

ATLAS = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main"
MCP_LATEST = "https://modelcontextprotocol.io/specification/latest"
MCP_REVISION = "2026-07-28"                     # the revision the MCP labs and lessons cite
MAX_BYTES = 8_000_000
# What each catalog ID is called in the edition checked: an ID can keep its number and change its meaning.
ATLAS_NAMES = {
    "AML.T0005.001": "Replicate Behavior from Model Outputs",
    "AML.T0010.005": "AI Agent Tool",
    "AML.T0015": "Evade AI Model",
    "AML.T0018.003": "Modify AI Model Input/Output Processing",
    "AML.T0020": "Training Data Poisoning",
    "AML.T0024": "Exfiltration via AI Inference API",
    "AML.T0029": "Denial of AI Service",
    "AML.T0034": "Cost Harvesting",
    "AML.T0034.000": "Excessive Queries",
    "AML.T0034.002": "Agentic Resource Consumption",
    "AML.T0043": "Craft Adversarial Data",
    "AML.T0043.004": "Insert Backdoor Trigger",
    "AML.T0046": "Spamming AI System with Chaff Data",
    "AML.T0048.000": "Financial Harm",
    "AML.T0050": "Command and Scripting Interpreter",
    "AML.T0051.000": "Direct",
    "AML.T0051.001": "Indirect",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0055": "Unsecured Credentials",
    "AML.T0060": "Publish Hallucinated Entities",
    "AML.T0061": "LLM Prompt Self-Replication",
    "AML.T0062": "Discover LLM Hallucinations",
    "AML.T0068": "LLM Prompt Obfuscation",
    "AML.T0070": "RAG Poisoning",
    "AML.T0071": "False RAG Entry Injection",
    "AML.T0073": "Impersonation",
    "AML.T0074": "Masquerading",
    "AML.T0077": "LLM Response Rendering",
    "AML.T0080.000": "Memory",
    "AML.T0081": "Modify AI Agent Configuration",
    "AML.T0083": "Credentials from AI Agent Configuration",
    "AML.T0085.000": "RAG Databases",
    "AML.T0085.001": "AI Agent Tools",
    "AML.T0085.003": "System Instructions",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
    "AML.T0091.000": "Application Access Token",
    "AML.T0101": "Data Destruction via AI Agent Tool Invocation",
    "AML.T0102": "Generate Malicious Commands",
    "AML.T0105": "Escape to Host",
    "AML.T0109": "AI Supply Chain Rug Pull",
    "AML.T0110": "AI Agent Tool Poisoning",
    "AML.T0115.002": "AI Agent Tools",
    "AML.T0130": "AI Agent Response Biasing",
    "AML.T0131": "Crafted AI Assistant Links",
    "AML.T0134": "AI Targeted Cloaking",
    "AML.T0137.000": "Infer Membership",
    "AML.T0137.002": "Invert AI Model",
    "AML.T0137.003": "Extract Memorized Data",
    "AML.T0147.000": "Training on Poisoned Data",
}


def fetch(url: str) -> tuple:
    """(final URL, text) of an https page, size-capped."""
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "hactu8-check"}), timeout=30) as resp:
        return resp.geturl(), resp.read(MAX_BYTES).decode("utf-8", "replace")


def newest_atlas(changelog: str) -> str:
    """The newest release named in the changelog, or ''."""
    found = re.findall(r"(?m)^## \[(\d{4}\.\d{2})\]", changelog)
    return max(found, default="")


def atlas_names(data: str) -> dict:
    """Every technique and sub-technique in an ATLAS v6 data file: {id: name}."""
    return dict(re.findall(r"(?m)^\s*(AML\.T\d{4}(?:\.\d{3})?):\s*\n\s+name: (.+?)\s*$", data))


def catalog_ids(key: str) -> set:
    return {ref for tid in techniques.TECHNIQUES for ref in techniques.TECHNIQUES[tid]["refs"].get(key, [])}


def mcp_revision(url: str) -> str:
    found = re.search(r"/specification/(\d{4}-\d{2}-\d{2})", url)
    return found.group(1) if found else ""


def main() -> int:
    edition = {key: ed for key, _, ed, _ in techniques.REF_LISTS}
    problems = []
    try:
        newest = newest_atlas(fetch(f"{ATLAS}/CHANGELOG.md")[1])
        data = fetch(f"{ATLAS}/dist/v6/ATLAS-{newest}.yaml")[1]
        revision = mcp_revision(fetch(MCP_LATEST)[0])
    except OSError as exc:
        print(f"could not read a source: {exc}", file=sys.stderr)
        return 2
    names = atlas_names(data)
    ids = set(names)
    if not newest or not ids or not revision:
        print("a source no longer has the shape this script reads", file=sys.stderr)
        return 2
    if newest != edition["atlas"]:
        problems.append(f"MITRE ATLAS {newest} is out; the catalog was checked against {edition['atlas']}")
    gone = sorted(catalog_ids("atlas") - ids)
    if gone:
        problems.append(f"IDs not in ATLAS {newest}: {', '.join(gone)}")
    for i, name in sorted(ATLAS_NAMES.items()):
        if i in names and names[i] != name:
            problems.append(f"{i} is now {names[i]!r}; it was {name!r} when checked")
    if len(ids) != techniques.REF_TOTALS["atlas"][0]:
        problems.append(f"ATLAS {newest} has {len(ids)} IDs; REF_TOTALS says {techniques.REF_TOTALS['atlas'][0]}")
    if revision != MCP_REVISION:
        problems.append(f"MCP specification {revision} is out; the labs cite {MCP_REVISION}")
    for line in problems:
        print(f"- {line}")
    for key in ("owasp_llm_2026", "owasp_asi_2026", "owasp_mcp_2025", "nist"):
        print(f"check by hand: {key}: {techniques.SOURCES[key]}")
    print("out of date" if problems else f"up to date: ATLAS {newest}, MCP {revision}.")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
