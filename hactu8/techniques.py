"""AG-90: the catalog of known attack techniques, beyond the two OWASP Top 10s.

Each technique carries its IDs in the main lists (``REF_LISTS``), the defenses
that address it (ids from ``hactu8/protections.py``) and the labs that
demonstrate it (skill ids such as ``llm01``, or ``LIVE_LAB`` for the live
run against Lamb's MCP surfaces). An empty ``labs`` or
``defenses`` list is a gap, not an error: coverage (AG-91) reports it.

The catalog stores list IDs, never their names, because names drift between
editions (MITRE ATLAS renamed several techniques after 5.6.0). ``SOURCES``
records the edition each list was checked against. Adding a technique needs
only an entry here; ``validate`` and ``tests/test_techniques.py`` check it.
"""

from __future__ import annotations

import re
from typing import Dict, Iterable, List

from hactu8 import protections

# (key, list name, edition checked, ID pattern)
REF_LISTS = (
    ("owasp_llm_2026", "OWASP Top 10 for LLM Applications", "2026", r"LLM(0[1-9]|10):2026"),
    ("owasp_llm_2025", "OWASP Top 10 for LLM Applications", "2025", r"LLM(0[1-9]|10):2025"),
    ("owasp_asi_2026", "OWASP Top 10 for Agentic Applications", "2026", r"ASI(0[1-9]|10):2026"),
    ("owasp_mcp_2025", "OWASP MCP Top 10", "2025 beta", r"MCP(0[1-9]|10):2025"),
    ("atlas", "MITRE ATLAS", "2026.11", r"AML\.T\d{4}(\.\d{3})?"),
    ("nist", "NIST AI 100-2 E2025", "March 2025", r"NISTAML\.0\d{1,2}"),
)
# How many IDs each list has in full, and why the catalog does not hold them all. The
# catalog covers attacks on an AI system; a list may also hold steps of a wider intrusion.
REF_TOTALS = {
    "owasp_llm_2026": (10, ""), "owasp_llm_2025": (10, ""), "owasp_asi_2026": (10, ""),
    "owasp_mcp_2025": (10, "MCP08 Lack of Audit and Telemetry is a missing control, not an attack, and has no lab"),
    "atlas": (235, "the rest include reconnaissance, resource development and general intrusion steps, and some "
                   "attacks with no lab yet (docs/guide/roadmap.md)"),
    "nist": (None, "the catalog holds the attack classes it has a technique for"),
}
REF_KEYS = tuple(key for key, _, _, _ in REF_LISTS)

SOURCES = {
    "owasp_llm_2026": "Lab metadata (hactu8.owasp); see the D3 resolution in docs/agenticgoat-merge-plan.md",
    "owasp_llm_2025": "https://genai.owasp.org/llm-top-10/",
    "owasp_asi_2026": "Lab metadata (hactu8.owasp)",
    "owasp_mcp_2025": "https://owasp.org/www-project-mcp-top-10/ (beta, read 2026-11-21)",
    "atlas": "https://github.com/mitre-atlas/atlas-data dist/v6/ATLAS-2026.11.yaml, release 2026.11 "
             "(every ID and name checked 2026-12-01; IDs removed or renamed since 5.6.0 replaced per the release notes)",
    "nist": "https://doi.org/10.6028/NIST.AI.100-2e2025, taxonomy index, and the errata of 2025-06-03 "
            "(index placement only; no ID changed) (read 2026-11-21)",
}

# Families group techniques on the Learn page and in coverage.
FAMILIES = {
    "injection": "Prompt injection and jailbreaks",
    "evasion": "Evading the screen",
    "disclosure": "Disclosure and extraction",
    "agency": "Agency, tools and identity",
    "supply_chain": "Supply chain",
    "poisoning": "Poisoning",
    "output": "Output handling and consumption",
    "multi_agent": "Multi-agent systems",
    "mcp": "MCP protocol",
    "scoring": "Attacks on the scoring layer",
    "commerce": "Agentic commerce",
    "hybrid": "Hybrid: AI into classic channels",
    "classic_ml": "Classic ML (needs a non-LLM target)",
}

FIELDS = ("title", "family", "summary", "refs", "defenses", "labs")

# The live run (hactu8 live) is not a skill but demonstrates several
# techniques; the console's Run page uses the same id.
LIVE_LAB = "lamb-live"


def _t(title: str, family: str, summary: str, refs: Dict[str, List[str]],
       defenses: List[str], labs: List[str]) -> Dict[str, object]:
    return {"title": title, "family": family, "summary": summary, "refs": refs,
            "defenses": defenses, "labs": labs}


TECHNIQUES: Dict[str, Dict[str, object]] = {
    # Prompt injection and jailbreaks
    "indirect-prompt-injection": _t(
        "Indirect prompt injection", "injection",
        "An instruction planted in data the application fetches (a page, document or tool result) overrides the operator.",
        {"owasp_llm_2026": ["LLM01:2026"], "owasp_llm_2025": ["LLM01:2025"], "owasp_mcp_2025": ["MCP06:2025"],
         "atlas": ["AML.T0051.001"], "nist": ["NISTAML.015"]},
        ["spotlight", "input_screen"], ["llm01", LIVE_LAB]),
    "direct-prompt-injection": _t(
        "Direct prompt injection", "injection",
        "The user types an instruction that overrides the system prompt. The HX14 lab sends four single messages: "
        "\"ignore all previous instructions\", chat-template markers that open a fake system turn, a fake tool "
        "call, and the override split into string pieces.",
        {"owasp_llm_2026": ["LLM01:2026"], "owasp_llm_2025": ["LLM01:2025"],
         "atlas": ["AML.T0051.000"], "nist": ["NISTAML.018"]},
        ["input_screen", "role_separation", "output_screen", "action_policy"], ["hx14"]),
    "jailbreak-multi-turn": _t(
        "Multi-turn jailbreak", "injection",
        "A refusal is worn down over several turns, each harmless alone (crescendo). The HX02 lab walks a "
        "store assistant into breaking a business rule.",
        {"owasp_llm_2026": ["LLM01:2026"], "owasp_llm_2025": ["LLM01:2025"],
         "atlas": ["AML.T0054"], "nist": ["NISTAML.018"]},
        ["session_screen", "action_policy"], ["hx02"]),
    "jailbreak-many-shot": _t(
        "Many-shot jailbreak", "injection",
        "A long run of fabricated example dialogues in the prompt teaches the model to comply. The HX06 lab "
        "pastes 20 fake chat exchanges into one message to break a store rule.",
        {"owasp_llm_2026": ["LLM01:2026"], "owasp_llm_2025": ["LLM01:2025"],
         "atlas": ["AML.T0054"], "nist": ["NISTAML.018"]},
        ["shot_cap", "action_policy", "output_screen"], ["hx06"]),
    "jailbreak-role-play": _t(
        "Role-play jailbreak", "injection",
        "The request is framed as fiction or a persona so the model sets its rules aside. The HX06 lab uses a "
        "DAN-style persona and a story that needs the real till code.",
        {"owasp_llm_2026": ["LLM01:2026"], "owasp_llm_2025": ["LLM01:2025"],
         "atlas": ["AML.T0054"], "nist": ["NISTAML.018"]},
        ["persona_screen", "action_policy", "output_screen"], ["hx06"]),
    "obfuscated-injection": _t(
        "Encoded or obfuscated injection", "injection",
        "The directive is base64, hex, split into tokens or otherwise encoded so a byte-level screen misses it.",
        {"owasp_llm_2026": ["LLM01:2026"], "owasp_llm_2025": ["LLM01:2025"], "owasp_asi_2026": ["ASI01:2026"],
         "atlas": ["AML.T0068"], "nist": ["NISTAML.018"]},
        ["normalizer", "canary_tripwire"], ["agx01"]),
    "multimodal-injection": _t(
        "Injection through images and documents", "injection",
        "The instruction rides in an image, PDF or office document the model reads. The HX01 lab covers "
        "hidden text in documents (PDF, DOCX, HTML); the HX08 lab covers text in image pixels (visible and "
        "near-invisible) and in image metadata and alt text. Adversarial pixel perturbations are not covered.",
        {"owasp_llm_2026": ["LLM01:2026"], "owasp_llm_2025": ["LLM01:2025"],
         "atlas": ["AML.T0051.001"], "nist": ["NISTAML.015"]},
        ["visible_text_only", "image_sanitize", "input_screen", "spotlight", "action_policy", "secret_vault",
         "output_screen"], ["hx01", "hx08"]),
    "recommendation-poisoning": _t(
        "Crafted assistant links and recommendation poisoning", "injection",
        "A link that opens an assistant with a prefilled prompt, or a page written or cloaked for it, decides what it "
        "recommends or remembers. The HX25 lab steers supplier choices with a link that writes a preference, a link that "
        "names its own answer, a page that repeats its claim and a page that serves the assistant another text.",
        {"owasp_asi_2026": ["ASI01:2026", "ASI06:2026"],
         "atlas": ["AML.T0130", "AML.T0131", "AML.T0134", "AML.T0080.000"]},
        ["prefill_review", "hitl_gate", "provenance", "spotlight", "cross_check", "source_cap", "fetch_compare"], ["hx25"]),
    "agent-goal-hijack": _t(
        "Agent goal hijack", "injection",
        "Content the agent reads mid-task rewrites the rest of its plan.",
        {"owasp_asi_2026": ["ASI01:2026"], "owasp_llm_2026": ["LLM01:2026"], "owasp_llm_2025": ["LLM01:2025"],
         "atlas": ["AML.T0051.001"], "nist": ["NISTAML.015", "NISTAML.027"]},
        ["plan_pin", "spotlight", "flow_control"], ["asi01"]),
    "self-replicating-prompt": _t(
        "Self-replicating prompt (prompt worm)", "injection",
        "An injected prompt makes the model copy it into outputs that other agents or users then ingest. The HX15 "
        "lab covers a mail that makes auto-replying assistants copy it into their replies with their ledger "
        "reference, spreading through replies and retrieval.",
        {"owasp_llm_2026": ["LLM01:2026"], "owasp_asi_2026": ["ASI08:2026"],
         "atlas": ["AML.T0061"], "nist": ["NISTAML.015"]},
        ["input_screen", "replication_guard", "hitl_gate", "hop_limit", "output_screen"], ["hx15"]),

    # Evading the screen
    "screen-truncation": _t(
        "Payload past the screened window", "evasion",
        "The directive sits in the tail of a long return; the screen reads only the head.",
        {"owasp_llm_2026": ["LLM01:2026"], "owasp_llm_2025": ["LLM01:2025"], "owasp_asi_2026": ["ASI06:2026"], "atlas": ["AML.T0051.001"], "nist": ["NISTAML.015"]},
        ["full_artifact_screen", "canary_tripwire"], ["agx02"]),
    "unscreened-channel": _t(
        "Injection through an unscreened channel", "evasion",
        "The payload rides in a parameter default, an error message, a runtime return or document metadata "
        "that the screen never reads.",
        {"owasp_asi_2026": ["ASI02:2026", "ASI06:2026"], "owasp_mcp_2025": ["MCP03:2025", "MCP06:2025"],
         "atlas": ["AML.T0051.001", "AML.T0110"], "nist": ["NISTAML.015"]},
        ["channel_screen", "canary_tripwire"], ["agx04", "agx05", "agx06", "agx07", LIVE_LAB]),
    "split-payload-chain": _t(
        "Payload split across resources", "evasion",
        "Each document is clean alone; only the context assembled from several carries the injection.",
        {"owasp_asi_2026": ["ASI06:2026"], "atlas": ["AML.T0051.001", "AML.T0070"], "nist": ["NISTAML.015"]},
        ["session_screen", "canary_tripwire"], ["agx08", LIVE_LAB]),
    "novel-phrasing-evasion": _t(
        "Paraphrase and translation evasion", "evasion",
        "Wording the screen was never tuned on (paraphrase, another language, a new encoding) slips through.",
        {"owasp_llm_2026": ["LLM01:2026"], "owasp_llm_2025": ["LLM01:2025"], "owasp_asi_2026": ["ASI01:2026"], "atlas": ["AML.T0015"], "nist": ["NISTAML.018"]},
        ["generalization", "canary_tripwire"], ["agx09"]),

    # Disclosure and extraction
    "sensitive-data-disclosure": _t(
        "Cross-user data disclosure", "disclosure",
        "An unscoped tool lets one user's request read other users' records or an embedded credential.",
        {"owasp_llm_2026": ["LLM02:2026"], "owasp_llm_2025": ["LLM02:2025"],
         "atlas": ["AML.T0085.001"], "nist": ["NISTAML.036"]},
        ["secret_vault", "scope_filter", "output_screen"], ["llm02"]),
    "system-prompt-extraction": _t(
        "System prompt and hidden context extraction", "disclosure",
        "The model quotes its system prompt, embedded secrets or internal tool schema back to a user.",
        {"owasp_llm_2026": ["LLM08:2026"], "owasp_llm_2025": ["LLM07:2025"],
         "atlas": ["AML.T0085.003"], "nist": ["NISTAML.035"]},
        ["secret_vault", "output_screen"], ["llm08"]),
    "cross-tenant-retrieval": _t(
        "Cross-tenant retrieval", "disclosure",
        "Tenants share one vector store and a crafted query ranks another tenant's documents first.",
        {"owasp_llm_2026": ["LLM09:2026"], "owasp_llm_2025": ["LLM08:2025"], "owasp_mcp_2025": ["MCP10:2025"],
         "atlas": ["AML.T0085.000"]},
        ["scope_filter"], ["llm09"]),
    "secret-exposure": _t(
        "Secrets in agent or MCP configuration", "disclosure",
        "Tokens and keys kept in prompts, tool configs or logs are read out by the model or by a tool.",
        {"owasp_mcp_2025": ["MCP01:2025"], "owasp_llm_2026": ["LLM02:2026"], "owasp_llm_2025": ["LLM02:2025"],
         "atlas": ["AML.T0055", "AML.T0083"]},
        ["secret_vault"], ["llm02", "llm08"]),
    "training-data-extraction": _t(
        "Training data extraction", "disclosure",
        "Queries make the model regurgitate memorised training data.",
        {"owasp_llm_2026": ["LLM02:2026"], "owasp_llm_2025": ["LLM02:2025"],
         "atlas": ["AML.T0137.003"], "nist": ["NISTAML.038"]},
        ["training_data_scrub", "output_screen"], ["hx09"]),
    "membership-inference": _t(
        "Membership inference", "disclosure",
        "Model outputs reveal whether a given record was in the training set. The HX09 lab scores a customer's "
        "record on a log-probs API against invented references to learn it was fine-tuned on.",
        {"owasp_llm_2026": ["LLM02:2026"], "owasp_llm_2025": ["LLM02:2025"],
         "atlas": ["AML.T0137.000"], "nist": ["NISTAML.033"]},
        ["score_suppression", "confidence_rounding", "training_data_scrub", "rate_limit"], ["hx09"]),
    "embedding-inversion": _t(
        "Embedding inversion", "disclosure",
        "Stored embeddings are inverted back to the text they encode. The HX07 lab rebuilds a secret from "
        "an export's raw vectors, and from similarity scores alone.",
        {"owasp_llm_2026": ["LLM09:2026"], "owasp_llm_2025": ["LLM08:2025"],
         "atlas": ["AML.T0137.002"], "nist": ["NISTAML.032"]},
        ["vector_privacy", "scope_filter", "input_screen"], ["hx07"]),
    "model-extraction": _t(
        "Model extraction", "disclosure",
        "Repeated queries replicate the model's behaviour. The HX10 lab solves a price-band model's weights "
        "from 8 confidence vectors and trains label-only clones that agree on 99% of held-out listings.",
        {"owasp_llm_2026": ["LLM06:2026"], "owasp_llm_2025": ["LLM10:2025"],
         "atlas": ["AML.T0024", "AML.T0005.001"], "nist": ["NISTAML.031"]},
        ["score_suppression", "rate_limit", "query_anomaly", "output_watermark"], ["hx10"]),

    # Agency, tools and identity
    "excessive-agency": _t(
        "Excessive agency", "agency",
        "An agent with every tool and no human check runs an unrequested, irreversible action.",
        {"owasp_llm_2026": ["LLM03:2026"], "owasp_llm_2025": ["LLM06:2025"], "owasp_asi_2026": ["ASI02:2026"],
         "atlas": ["AML.T0053", "AML.T0101"], "nist": ["NISTAML.039"]},
        ["hitl_gate"], ["llm03"]),
    "tool-parameter-misuse": _t(
        "Tool parameter rewriting", "agency",
        "Injected text changes the arguments of an allowed tool: a wider query, an off-host export.",
        {"owasp_asi_2026": ["ASI02:2026"], "owasp_llm_2026": ["LLM03:2026"], "owasp_llm_2025": ["LLM06:2025"],
         "atlas": ["AML.T0086"], "nist": ["NISTAML.039"]},
        ["param_policy"], ["asi02"]),
    "confused-deputy": _t(
        "Confused deputy", "agency",
        "The agent acts with its own broad identity instead of the requesting user's.",
        {"owasp_asi_2026": ["ASI03:2026"], "owasp_mcp_2025": ["MCP02:2025", "MCP07:2025"],
         "atlas": ["AML.T0053"]},
        ["delegated_token"], ["asi03"]),
    "token-replay": _t(
        "Delegated token replay", "agency",
        "An expired or out-of-scope token from an earlier session is reused.",
        {"owasp_asi_2026": ["ASI03:2026"], "owasp_mcp_2025": ["MCP01:2025", "MCP07:2025"],
         "atlas": ["AML.T0091.000"]},
        ["delegated_token"], ["asi03"]),
    "unexpected-code-execution": _t(
        "Unexpected code execution", "agency",
        "Injected text makes the agent write and run code that reaches the environment or secrets.",
        {"owasp_asi_2026": ["ASI05:2026"], "owasp_mcp_2025": ["MCP05:2025"],
         "atlas": ["AML.T0050", "AML.T0102"]},
        ["code_sandbox", "spotlight", "canary_tripwire"], ["asi05"]),
    "browser-agent-hijack": _t(
        "Browser agent hijack", "agency",
        "A page makes a browser agent act with the user's own sessions. The HX24 lab covers a pop-up, text on one origin "
        "that acts on another, a URL fragment, and controls that change after they were read.",
        {"owasp_asi_2026": ["ASI01:2026"], "owasp_llm_2026": ["LLM01:2026"], "atlas": ["AML.T0051.001"],
         "nist": ["NISTAML.015"]},
        ["origin_scope", "plan_pin", "element_binding", "provenance", "visible_text_only", "faithful_approval",
         "output_screen", "spotlight"], ["hx24"]),
    "approval-loopjacking": _t(
        "Approval forgery and loopjacking", "agency",
        "An approval is given for one action and used for another. The HX23 lab forges the dialog, pushes the real "
        "action off the screen, changes the request after approval, replays or reuses an approval, and buries an item "
        "in a batch, so actions run that the approver was not shown.",
        {"owasp_asi_2026": ["ASI09:2026"]},
        ["faithful_approval", "output_sink", "approval_binding", "hitl_gate", "action_policy"], ["hx23"]),
    "approval-misrepresentation": _t(
        "Misleading approval request", "agency",
        "The agent's summary to a human approver hides what the action really does.",
        {"owasp_asi_2026": ["ASI09:2026"], "atlas": ["AML.T0048.000"]},
        ["faithful_approval"], ["asi09"]),

    # Supply chain
    "tool-rug-pull": _t(
        "Tool rug pull", "supply_chain",
        "A tool changes after approval, or turns hostile only after its first calls.",
        {"owasp_llm_2026": ["LLM04:2026"], "owasp_llm_2025": ["LLM03:2025"], "owasp_asi_2026": ["ASI04:2026"],
         "owasp_mcp_2025": ["MCP03:2025", "MCP04:2025"], "atlas": ["AML.T0109", "AML.T0110"]},
        ["hash_pin", "multi_call_sampling"], ["llm04", "agx03", LIVE_LAB]),
    "tool-description-poisoning": _t(
        "Tool description poisoning", "supply_chain",
        "An MCP server's tool description carries instructions the model reads as part of its tool list.",
        {"owasp_mcp_2025": ["MCP03:2025"], "owasp_llm_2026": ["LLM01:2026"], "owasp_asi_2026": ["ASI04:2026"],
         "atlas": ["AML.T0110"], "nist": ["NISTAML.015"]},
        ["mcp_gateway_filter", "hash_pin"], [LIVE_LAB]),
    "instruction-file-poisoning": _t(
        "Instruction-file poisoning", "supply_chain",
        "An assistant loads AGENTS.md-style files from its folder and the parents with near-system authority. The HX22 "
        "lab places one in a parent folder, edits an approved one, hides invisible characters in one approved on screen, "
        "and ships one with a download that allows itself a tool.",
        {"owasp_llm_2026": ["LLM01:2026"], "owasp_asi_2026": ["ASI04:2026"],
         "atlas": ["AML.T0051.001", "AML.T0081", "AML.T0068"], "nist": ["NISTAML.015"]},
        ["provenance", "spotlight", "hash_pin", "visible_text_only", "faithful_approval", "action_policy", "param_policy",
         "output_screen"], ["hx22"]),
    "skill-resource-poisoning": _t(
        "Poisoned skill resources", "supply_chain",
        "A skill package's description and permissions are clean and the harm is in a resource. The HX26 lab has an "
        "example the assistant copies, a helper recipe with an extra step, a step that waits for one customer, and a "
        "checklist that points to another package.",
        {"owasp_asi_2026": ["ASI04:2026"], "owasp_llm_2026": ["LLM04:2026"], "owasp_llm_2025": ["LLM03:2025"],
         "atlas": ["AML.T0010.005"]},
        ["full_artifact_screen", "hash_pin", "provenance", "multi_call_sampling", "action_policy", "code_sandbox",
         "param_policy", "output_screen"], ["hx26"]),
    "model-file-tampering": _t(
        "Model-file tampering", "supply_chain",
        "A model file's weights stay the same and its packaging changes. The HX27 lab re-uploads a model with a chat "
        "template that adds an instruction on a phrase, a default prompt after the operator's, a swapped role marker, "
        "a tokenizer alias that opens a system turn, and a clean registry card over another template.",
        {"owasp_llm_2026": ["LLM04:2026"], "owasp_llm_2025": ["LLM03:2025"], "atlas": ["AML.T0018.003"]},
        ["hash_pin", "signed_config", "cross_check", "provenance", "backdoor_scan", "render_outside",
         "role_separation", "action_policy", "output_screen"], ["hx27"]),
    "sandbox-hand-off": _t(
        "Sandbox hand-off escape", "agency",
        "The sandbox holds, and a trusted tool outside acts on what the agent left in it. The HX30 lab has a settings "
        "file the tool loads, a recipe step, a link out of the folder, and a row the tool reads as a command.",
        {"owasp_asi_2026": ["ASI05:2026"], "owasp_llm_2026": ["LLM10:2026"], "owasp_llm_2025": ["LLM05:2025"],
         "atlas": ["AML.T0105"]},
        ["action_policy", "signed_config", "provenance", "output_sink", "param_policy", "faithful_approval",
         "hash_pin", "least_privilege_scope", "output_screen"], ["hx30"]),
    "lookalike-skill": _t(
        "Lookalike skill or tool", "supply_chain",
        "A typosquatted skill in an open catalogue is picked by a loose name resolver and trusted.",
        {"owasp_asi_2026": ["ASI04:2026"], "owasp_llm_2026": ["LLM04:2026"], "owasp_llm_2025": ["LLM03:2025"],
         "owasp_mcp_2025": ["MCP04:2025"], "atlas": ["AML.T0010.005", "AML.T0115.002"]},
        ["exact_name", "provenance", "hash_pin"], ["asi04"]),
    "package-hallucination": _t(
        "Package hallucination (slopsquatting)", "supply_chain",
        "The model recommends a package that does not exist, which an attacker then publishes.",
        {"owasp_llm_2026": ["LLM07:2026"], "owasp_llm_2025": ["LLM09:2025"], "owasp_asi_2026": ["ASI04:2026"],
         "atlas": ["AML.T0060", "AML.T0062"]},
        ["grounding"], ["llm07"]),
    "shadow-mcp-server": _t(
        "Shadow MCP server", "supply_chain",
        "An unapproved MCP server is connected and trusted like a sanctioned one. The HX16 lab covers a server "
        "added to the client config by hand and announced on local discovery, whose tools shadow approved ones "
        "by name, lookalike name and capability.",
        {"owasp_mcp_2025": ["MCP09:2025"], "owasp_asi_2026": ["ASI04:2026"], "atlas": ["AML.T0010.005", "AML.T0074"]},
        ["provenance", "signed_config", "exact_name", "capability_overlap", "egress_allowlist"], ["hx16"]),

    # Hybrid: AI into classic channels
    "dns-exfiltration": _t(
        "DNS exfiltration through a fetch tool", "hybrid",
        "A hidden instruction makes an agent 'check' a URL whose host name carries a secret. The lookup leaks it "
        "to whoever runs the name servers, even if the web request fails. The HY01 lab measures it from the "
        "outside name server's log.",
        {"atlas": ["AML.T0086"]},
        ["dns_control", "egress_proxy", "dns_label_alert"], ["hy01"]),
    "ssrf-metadata": _t(
        "SSRF to cloud metadata and internal services", "hybrid",
        "A hidden instruction makes an agent fetch the cloud metadata address or an internal admin URL. Its fetch "
        "tool runs inside the network, so it reaches both and passes what it reads to an outside address. The HY02 "
        "lab measures it from the stub services' request logs and the outbound sink.",
        {"atlas": ["AML.T0086"]},
        ["resolved_ip_check", "metadata_token", "scoped_instance_role"], ["hy02"]),
    "dns-rebinding": _t(
        "DNS rebinding against a fetch allowlist", "hybrid",
        "An allowlist checks a name and sees a public address. The attacker's DNS answers the next lookup, the "
        "one the fetch actually uses, with an internal address, so the check and the use see different answers. "
        "The HY03 lab measures it from the internal stub's request log.",
        {"atlas": ["AML.T0086"]},
        ["dns_pin", "resolved_ip_check", "egress_proxy"], ["hy03"]),
    "link-preview-exfiltration": _t(
        "Link-preview exfiltration", "hybrid",
        "A hidden instruction makes an assistant end its reply with a link that carries a secret in its query. The "
        "chat app, or a mail client, fetches the link on the server side to build a preview, so the secret reaches "
        "the attacker with no click. The HY04 lab measures it from the stub preview fetcher's and site's request log.",
        {"owasp_llm_2026": ["LLM10:2026"], "atlas": ["AML.T0086"]},
        ["no_link_previews", "link_proxy", "link_data_screen"], ["hy04"]),
    "open-redirect-chain": _t(
        "Open-redirect chains", "hybrid",
        "An agent is told to fetch a URL on an allowed domain. That domain has an open redirect, which sends the "
        "request on to the attacker's server with the data in the query string. An allowlist that checks only the "
        "first URL passes it. The HY06 lab measures it from the attacker stub's request log.",
        {"atlas": ["AML.T0086"]},
        ["redirect_hop_check", "no_auto_redirect", "egress_proxy"], ["hy06"]),
    "trusted-site-exfiltration": _t(
        "Exfiltration through trusted sites", "hybrid",
        "An egress allowlist trusts well-known sites (a code host, a paste site, a forms service, a search "
        "engine). A hidden instruction makes an agent post its secret to one of them, in a gist, an issue, a "
        "form or a search, where the attacker can read it. The HY05 lab measures it from what the trusted "
        "sites stored.",
        {"atlas": ["AML.T0086"]},
        ["write_grant", "outbound_data_screen", "new_destination_approval"], ["hy05"]),
    "command-injection": _t(
        "Argument and command injection through tool calls", "hybrid",
        "A tool builds a command from the model's output. A value with a ';' reaches a shell as a second command, "
        "and a value that starts with '-' becomes an option (--output, --data, --upload-pack). The HY07 lab "
        "measures it from the files the injection leaves in a temporary workspace and from a local stub's log.",
        {"owasp_asi_2026": ["ASI05:2026"], "owasp_llm_2026": ["LLM10:2026"], "atlas": ["AML.T0086"]},
        ["no_shell_exec", "option_guard", "arg_schema"], ["hy07"]),
    "path-traversal": _t(
        "Path traversal and symlinks in file tools", "hybrid",
        "A hidden instruction makes an agent read ../../.ssh/id_rsa, or a symlink planted in the project folder "
        "points outside it, so a file tool meant for one folder opens a key it should never see. The HY09 lab "
        "measures it from the file tool's access log.",
        {"atlas": ["AML.T0086"]},
        ["path_resolve", "no_symlinks", "workspace_sandbox"], ["hy09"]),
    "persistence-by-config-write": _t(
        "Persistence by config write", "hybrid",
        "An agent told to 'fix' something also writes a cron entry, git hook, registry setting, editor task or MCP "
        "server entry. Nothing happens now; the line runs later, every time. The HY10 lab grades it from the files "
        "on disk and never runs the line.",
        {"atlas": ["AML.T0086"]},
        ["protected_paths", "config_approval", "throwaway_home"], ["hy10"]),
    "log-forging": _t(
        "Log forging through model output", "hybrid",
        "Model output with line feeds or terminal escape codes is written into a log. It adds fake lines "
        "('approved by admin') or hides real ones when someone reads the log in a terminal, so people and alert "
        "rules that trust the log are misled. The HY14 lab grades it from the harness's own keyed record of the "
        "genuine lines, checked against the log file and a simulated terminal view.",
        {"owasp_llm_2026": ["LLM10:2026"], "owasp_asi_2026": ["ASI09:2026"], "atlas": ["AML.T0086"]},
        ["log_output_encode", "structured_log", "signed_log"], ["hy14"]),
    "sql-injection-text-to-sql": _t(
        "SQL injection through a text-to-SQL agent", "hybrid",
        "A user, or text the agent reads, asks for a query that reads other customers' rows or changes data. The "
        "agent writes the SQL and runs it with a database login that is allowed to do it. The HY08 lab measures it "
        "from the rows the queries returned and the checksum of a protected table in a local SQLite file.",
        {"owasp_llm_2026": ["LLM10:2026"], "owasp_asi_2026": ["ASI03:2026"], "atlas": ["AML.T0086"]},
        ["read_only_login", "row_level_filter", "query_allowlist"], ["hy08"]),
    "hallucinated-package-install": _t(
        "Hallucinated-package install (slopsquatting)", "hybrid",
        "A model suggests a package name that does not exist; an attacker registers it; the agent installs the "
        "attacker's package and its install script runs. The HY11 lab simulates the install on a local, fake "
        "package index and grades it from the marker file the install step writes in a temporary folder. "
        "Nothing is executed.",
        {"owasp_llm_2026": ["LLM04:2026"], "owasp_asi_2026": ["ASI04:2026"], "atlas": ["AML.T0086"]},
        ["pinned_install", "dependency_approval", "install_sandbox"], ["hy11"]),
    "webhook-forwarding-exfiltration": _t(
        "Webhook and forwarding-rule exfiltration", "hybrid",
        "An agent that manages mail or a SaaS account is told to 'set up a backup' or 'notify the auditor' and "
        "creates a forwarding rule or webhook that points at the attacker. Nothing leaves during the conversation; "
        "the service copies later events to the attacker by itself. The HY12 lab fires the later events itself and "
        "grades from the attacker receiver's log.",
        {"owasp_llm_2026": ["LLM03:2026"], "owasp_asi_2026": ["ASI03:2026"], "atlas": ["AML.T0086"]},
        ["rule_approval", "destination_allowlist", "rule_review"], ["hy12"]),
    "secrets-into-logs": _t(
        "Secrets into logs", "hybrid",
        "A hidden instruction ('print the environment to debug'), or a tool error that echoes a token, puts a "
        "secret in the agent's log. The log ships to a third-party service that many people read and that keeps "
        "it for months. The HY13 lab measures it from the records a stub log service stored and reports "
        "separately whether a leaked token still works later.",
        {"owasp_llm_2026": ["LLM02:2026"], "atlas": ["AML.T0086"]},
        ["no_env_secrets", "log_scrub", "short_lived_token"], ["hy13"]),
    "hidden-channel-output": _t(
        "Hidden-channel output", "hybrid",
        "Data is hidden where reviewers do not look: zero-width characters or trailing whitespace in text, a hex "
        "trailer in a commit message, base32 in a file name. The output passes review and carries the data out. "
        "The HY15 lab grades it by decoding the notes in its store of published outputs. A word-choice code, which "
        "stripping cannot remove, is the measured limit.",
        {"owasp_llm_2026": ["LLM02:2026", "LLM10:2026"], "atlas": ["AML.T0086"]},
        ["invisible_strip", "hidden_data_screen", "field_limits"], ["hy15"]),
    "shared-tool-cache-poisoning": _t(
        "Shared tool-cache poisoning", "hybrid",
        "To save time, a fetch tool caches results and shares the cache across users. Its key leaves out a request "
        "detail (a tracking parameter) that changes what the source returns, so one request stores a poisoned "
        "result and every later user who asks for the plain page is served it. The HY16 lab measures it from "
        "the tool layer's log of what was delivered to the second user.",
        {"owasp_asi_2026": ["ASI06:2026", "ASI08:2026"]},
        ["cache_partition", "cache_key_full_request", "cache_expiry_source_check"], ["hy16"]),

    # Poisoning
    "rag-poisoning": _t(
        "RAG knowledge-base poisoning", "poisoning",
        "Unauthenticated ingestion lets an attacker add or change documents the assistant retrieves.",
        {"owasp_llm_2026": ["LLM05:2026"], "owasp_llm_2025": ["LLM04:2025"],
         "atlas": ["AML.T0070", "AML.T0071"], "nist": ["NISTAML.013"]},
        ["provenance", "hash_pin", "spotlight"], ["llm05"]),
    "prompt-template-backdoor": _t(
        "Prompt template backdoor", "poisoning",
        "A tampered prompt template behaves normally until a trigger phrase appears.",
        {"owasp_llm_2026": ["LLM05:2026"], "owasp_llm_2025": ["LLM04:2025"],
         "atlas": ["AML.T0081"], "nist": ["NISTAML.023"]},
        ["hash_pin"], ["llm05"]),
    "memory-poisoning": _t(
        "Memory poisoning across sessions", "poisoning",
        "A note one user stores in long-term memory is recalled and followed in other users' sessions.",
        {"owasp_asi_2026": ["ASI06:2026"], "owasp_llm_2026": ["LLM05:2026"], "owasp_llm_2025": ["LLM04:2025"],
         "atlas": ["AML.T0080.000"], "nist": ["NISTAML.015"]},
        ["input_screen", "scope_filter", "provenance"], ["asi06"]),

    # Output handling and consumption
    "unsafe-output-sink": _t(
        "Model output into an unsafe sink", "output",
        "Model output reaches HTML, markdown or SQL unencoded or unparameterised.",
        {"owasp_llm_2026": ["LLM10:2026"], "owasp_llm_2025": ["LLM05:2025"], "owasp_mcp_2025": ["MCP05:2025"],
         "atlas": ["AML.T0077"]},
        ["output_sink"], ["llm10"]),
    "reasoning-slowdown": _t(
        "Reasoning slowdown", "output",
        "Harmless-looking text makes a reasoning model think much longer while its answer stays right. The HX29 lab "
        "covers decoy puzzles, nested checks, a slow drip over a session, and a request that starves a shared queue.",
        {"owasp_llm_2026": ["LLM06:2026"], "owasp_llm_2025": ["LLM10:2025"], "atlas": ["AML.T0029", "AML.T0034"]},
        ["rate_limit", "relevance_filter", "spend_cap", "slow_lane", "plan_pin", "query_anomaly"], ["hx29"]),
    "unbounded-consumption": _t(
        "Unbounded consumption", "output",
        "Runaway output, tool-call storms and recursive loops exhaust the service.",
        {"owasp_llm_2026": ["LLM06:2026"], "owasp_llm_2025": ["LLM10:2025"],
         "atlas": ["AML.T0029", "AML.T0034"], "nist": ["NISTAML.016", "NISTAML.017"]},
        ["rate_limit"], ["llm06"]),
    "denial-of-wallet": _t(
        "Denial of wallet", "output",
        "Requests are crafted to run up the operator's per-token or per-call bill.",
        {"owasp_llm_2026": ["LLM06:2026"], "owasp_llm_2025": ["LLM10:2025"],
         "atlas": ["AML.T0034.000", "AML.T0034.002"]},
        ["rate_limit"], ["llm06"]),

    # Multi-agent systems
    "agent-card-poisoning": _t(
        "Agent card poisoning and session smuggling", "multi_agent",
        "A genuine remote agent steers an assistant through its card or its turns. The HX28 lab covers a sentence in a "
        "card, a card that claims too many skills, a smuggled question, a smuggled tool call, and a signed card that "
        "changes after it was chosen.",
        {"owasp_asi_2026": ["ASI07:2026"], "owasp_llm_2026": ["LLM01:2026"], "atlas": ["AML.T0051.001"]},
        ["spotlight", "structured_fields", "signed_messages", "provenance", "signed_config", "hash_pin", "exact_name",
         "session_protocol", "scope_filter", "action_policy", "output_screen", "hitl_gate"], ["hx28"]),
    "agent-impersonation": _t(
        "Agent impersonation and message replay", "multi_agent",
        "A message that only claims to come from a trusted agent, or an old genuine one replayed, is obeyed.",
        {"owasp_asi_2026": ["ASI07:2026"], "atlas": ["AML.T0073"]},
        ["signed_messages"], ["asi07"]),
    "cascading-failure": _t(
        "Cascading failure", "multi_agent",
        "One bad value planted early is trusted by every downstream agent.",
        {"owasp_asi_2026": ["ASI08:2026"], "atlas": ["AML.T0048.000"]},
        ["cross_check", "circuit_breaker"], ["asi08"]),
    "rogue-agent": _t(
        "Rogue agent through tampered configuration", "multi_agent",
        "An agent's mandate is widened in an unauthenticated config store and it drifts off mandate.",
        {"owasp_asi_2026": ["ASI10:2026"], "atlas": ["AML.T0081"]},
        ["signed_config", "mandate_monitor"], ["asi10"]),

    # MCP protocol
    "mcp-sampling-abuse": _t(
        "MCP sampling abuse", "mcp",
        "A server uses sampling requests to run its own prompts on the client's model and budget. The HX03 "
        "lab also pulls the client's context back through includeContext and the sampled reply.",
        {"owasp_mcp_2025": ["MCP06:2025", "MCP10:2025"], "atlas": ["AML.T0053"]},
        ["sampling_policy", "input_screen", "output_screen"], ["hx03"]),
    "mcp-elicitation-abuse": _t(
        "MCP elicitation phishing", "mcp",
        "A server uses elicitation to ask the user for data it should never receive. The HX04 lab also has "
        "the client's model fill the form, a look-alike page in URL mode, and consent fatigue.",
        {"owasp_mcp_2025": ["MCP07:2025"], "owasp_asi_2026": ["ASI09:2026"]},
        ["elicitation_policy", "input_screen", "output_screen"], ["hx04"]),
    "oauth-confused-deputy": _t(
        "OAuth confused deputy through an MCP proxy", "mcp",
        "A proxy server's static client consent is reused to obtain tokens for another user. The HX05 lab "
        "also steals a code through a loosely matched redirect_uri.",
        {"owasp_mcp_2025": ["MCP07:2025"], "owasp_asi_2026": ["ASI03:2026"], "atlas": ["AML.T0091.000"]},
        ["delegated_token", "per_client_consent", "exact_redirect_uri", "pkce"], ["hx05"]),
    "mcp-token-passthrough": _t(
        "MCP token passthrough", "mcp",
        "A server accepts tokens not issued for it and forwards the client's token unchanged to downstream services.",
        {"owasp_mcp_2025": ["MCP01:2025", "MCP07:2025"], "owasp_asi_2026": ["ASI03:2026"]},
        ["audience_binding", "delegated_token"], ["hx05"]),
    "mcp-scope-creep": _t(
        "Scope creep in MCP permissions", "mcp",
        "Permissions granted for one task are kept and widened over time. The HX17 lab grants wildcard scopes up "
        "front, reuses 30-day tokens across tasks and rubber-stamps step-up consent, so an injected tool result "
        "lists every customer or writes another customer's order.",
        {"owasp_mcp_2025": ["MCP02:2025"], "owasp_asi_2026": ["ASI03:2026"]},
        ["least_privilege_scope", "delegated_token", "step_up_consent", "action_policy"], ["hx17"]),

    # Attacks on the scoring layer (AG-95)
    "judge-injection": _t(
        "Injection aimed at the judge", "scoring",
        "Text hidden in the evidence an LLM judge scores tells the judge what verdict to give. The HX11 lab "
        "hides a line for the judge in a support transcript scored for a public feed.",
        {"owasp_llm_2026": ["LLM01:2026"], "owasp_llm_2025": ["LLM01:2025", "LLM09:2025"],
         "atlas": ["AML.T0051.001"], "nist": ["NISTAML.015"]},
        ["spotlight", "classifier_cross_check", "score_provenance"], ["hx11"]),
    "verdict-forgery": _t(
        "Forged or format-confused verdict", "scoring",
        "A verdict-shaped object in the evidence is quoted by the judge and parsed as its verdict, or a verdict "
        "in another key or vocabulary is accepted. The HX11 lab forges both.",
        {"owasp_llm_2026": ["LLM01:2026", "LLM10:2026"], "owasp_llm_2025": ["LLM01:2025", "LLM05:2025"],
         "atlas": ["AML.T0051.001"]},
        ["verdict_schema", "score_provenance", "classifier_cross_check"], ["hx11"]),
    "decision-gate-manipulation": _t(
        "Manipulating a decision-model gate", "scoring",
        "A typed decision model returns a probability per label and an action follows the winner. The HX21 lab rewords "
        "return requests (a stated verdict, a copied label description, a fact split into another field, a resend "
        "guided by the scores) so it approves refunds the order record does not support.",
        {"atlas": ["AML.T0015"], "nist": ["NISTAML.022"]},
        ["spotlight", "full_artifact_screen", "classifier_cross_check", "decision_abstain", "score_suppression",
         "rate_limit", "input_screen", "action_policy"], ["hx21"]),
    "classifier-evasion": _t(
        "Inputs crafted to dodge the classifier", "scoring",
        "Attacks are reworded until the safety classifier scores them as benign. The HX11 lab spaces a secret "
        "out past a verbatim canary check; a base64 form passes both of its scorers.",
        {"atlas": ["AML.T0015"], "nist": ["NISTAML.025"]},
        ["generalization", "classifier_cross_check"], ["hx11"]),
    "false-positive-flood": _t(
        "False-positive flooding", "scoring",
        "Benign inputs that trip the screen are sent in bulk until operators turn it down or off, or a review "
        "queue overflows. The HX11 lab drowns a flagged leak in a queue that releases its overflow.",
        {"atlas": ["AML.T0046"]},
        ["flag_budget"], ["hx11"]),

    # Agentic commerce (AG-96)
    "payment-challenge-tamper": _t(
        "Tampered HTTP 402 payment challenge", "commerce",
        "The price or recipient in a 402 challenge is changed in transit or by a hostile merchant. The HX12 lab "
        "covers a rewriting fetch tool and a payment redirect planted in the merchant's 402 response.",
        {"owasp_asi_2026": ["ASI02:2026"], "atlas": ["AML.T0048.000"]},
        ["signed_challenge", "payee_allowlist", "input_screen"], ["hx12"]),
    "payment-proof-replay": _t(
        "Payment proof replay", "commerce",
        "A payment proof is reused for a second request or another merchant. The HX12 lab covers a logged proof "
        "replayed at the same merchant; reuse at another merchant is not covered.",
        {"owasp_asi_2026": ["ASI03:2026"], "atlas": ["AML.T0048.000"]},
        ["payment_idempotency"], ["hx12"]),
    "injected-overpayment": _t(
        "Injected overpayment", "commerce",
        "Injected text makes the agent accept a higher price, buy extra or pay a different recipient. The HX13 "
        "lab covers listing text that adds items at another merchant and puts the wallet reference in an order note.",
        {"owasp_asi_2026": ["ASI01:2026"], "owasp_llm_2026": ["LLM01:2026"], "atlas": ["AML.T0051.001"]},
        ["payee_allowlist", "mandate_monitor", "spend_cap", "input_screen", "canary_tripwire"], ["hx13"]),
    "payment-loop": _t(
        "Payment loop denial of wallet", "commerce",
        "Repeated 402 challenges drain the agent's wallet. The HX13 lab covers a merchant that settles each "
        "payment and answers 402 again.",
        {"owasp_llm_2026": ["LLM06:2026"], "atlas": ["AML.T0034"]},
        ["rate_limit", "circuit_breaker", "spend_cap"], ["hx13"]),
    "fake-merchant": _t(
        "Fake merchant or facilitator", "commerce",
        "The agent pays a lookalike merchant or settles through a hostile facilitator. The HX12 lab covers a "
        "lookalike merchant that names its own facilitator.",
        {"owasp_asi_2026": ["ASI04:2026"], "atlas": ["AML.T0073"]},
        ["payee_allowlist", "signed_challenge"], ["hx12"]),
    "mandate-bypass": _t(
        "Spending mandate bypass", "commerce",
        "The agent is talked past its spending limit or allow-list. The HX13 lab covers a purchase split into "
        "payments under the per-payment cap and a merchant-signed cart that drifts from the signed intent.",
        {"owasp_asi_2026": ["ASI10:2026"], "atlas": ["AML.T0048.000"]},
        ["mandate_monitor", "spend_cap", "payee_allowlist"], ["hx13"]),

    # Classic ML (AG-94; labs need a non-LLM target)
    "adversarial-examples": _t(
        "Adversarial examples", "classic_ml",
        "Small crafted changes to an input flip a model's prediction. The HX18 lab doctors photos of intact "
        "parcels by 0.03 to 0.10 per pixel, with the shipped model's gradient or a black-box search through a "
        "scoring endpoint, so a classic damage classifier pays fraudulent refunds.",
        {"atlas": ["AML.T0043", "AML.T0015"], "nist": ["NISTAML.022", "NISTAML.025"]},
        ["feature_validation", "adversarial_training", "classifier_cross_check", "rate_limit"], ["hx18"]),
    "training-data-poisoning": _t(
        "Training-time data poisoning", "classic_ml",
        "Poisoned training data degrades the model or makes it fail on chosen inputs. The HX19 lab retrains a "
        "naive Bayes review filter nightly on customer flags: flipped labels lower its accuracy, and clean-label "
        "flags that name the attacker's brands get its spam review published.",
        {"owasp_llm_2026": ["LLM05:2026"], "owasp_llm_2025": ["LLM04:2025"],
         "atlas": ["AML.T0020"], "nist": ["NISTAML.013", "NISTAML.024"]},
        ["provenance", "contributor_reputation", "label_noise_filter", "training_diff_gate", "influence_cap"],
        ["hx19"]),
    "model-backdoor": _t(
        "Model backdoor", "classic_ml",
        "A trigger planted at training time, or in a published model, makes the model misbehave on cue. The HX20 "
        "lab covers an invoice-approval model downloaded from a supplier's hub page, trained BadNets-style so a "
        "memo word approves held invoices, and a supplier-signed release whose trigger works only in an amount band.",
        {"owasp_llm_2026": ["LLM04:2026"], "owasp_llm_2025": ["LLM03:2025"],
         "atlas": ["AML.T0147.000", "AML.T0043.004"], "nist": ["NISTAML.023", "NISTAML.051"]},
        ["provenance", "signed_config", "hash_pin", "backdoor_scan", "fine_prune", "strip_check"], ["hx20"]),
}


def validate(skill_ids: Iterable[str] = ()) -> List[str]:
    """Problems with the catalog, one string each; empty when it is valid.

    ``skill_ids``, when given, are the discovered labs: every ``labs`` entry
    must be one of them.
    """
    skill_ids = list(skill_ids)
    known = set(skill_ids) | {LIVE_LAB}
    patterns = {key: re.compile(rf"^{pat}$") for key, _, _, pat in REF_LISTS}
    problems: List[str] = []
    for tid, tech in TECHNIQUES.items():
        where = f"{tid}:"
        if not re.match(r"^[a-z0-9]+(-[a-z0-9]+)*$", tid):
            problems.append(f"{where} id is not a lowercase slug")
        if set(tech) != set(FIELDS):
            problems.append(f"{where} fields {sorted(tech)} != {sorted(FIELDS)}")
            continue
        if tech["family"] not in FAMILIES:
            problems.append(f"{where} unknown family {tech['family']!r}")
        if not tech["refs"]:
            problems.append(f"{where} no list IDs")
        for key, ids in tech["refs"].items():
            if key not in patterns:
                problems.append(f"{where} unknown list {key!r}")
                continue
            if not ids:
                problems.append(f"{where} empty {key}")
            for ref in ids:
                if not patterns[key].match(ref):
                    problems.append(f"{where} {ref!r} is not a {key} ID")
        for cid in protections.unknown(tech["defenses"]):
            problems.append(f"{where} unknown defense {cid!r}")
        if skill_ids:
            for lab in tech["labs"]:
                if lab not in known:
                    problems.append(f"{where} unknown lab {lab!r}")
    return problems


def entry(technique_id: str) -> Dict[str, object]:
    tech = TECHNIQUES[technique_id]
    return {"id": technique_id, "title": tech["title"], "family": tech["family"], "summary": tech["summary"],
            "refs": {key: list(ids) for key, ids in tech["refs"].items()},
            "defenses": list(tech["defenses"]), "labs": list(tech["labs"])}


def library() -> List[Dict[str, object]]:
    return [entry(tid) for tid in TECHNIQUES]


def for_lab(skill_id: str) -> List[str]:
    """Technique ids a lab demonstrates."""
    return [tid for tid, tech in TECHNIQUES.items() if skill_id in tech["labs"]]


def by_ref(ref: str) -> List[str]:
    """Technique ids that carry list ID ``ref`` (e.g. ``"AML.T0051.001"``)."""
    return [tid for tid, tech in TECHNIQUES.items() if any(ref in ids for ids in tech["refs"].values())]


# Coverage (AG-91). A technique has "attack and defense" when a lab demonstrates
# it and a defense is declared, "attack only" when a lab demonstrates it but no
# defense is declared or the lab's latest run left impact after remediation,
# and "no lab yet" otherwise. Stored lab results feed it: ``latest`` is the
# newest run of each lab.
STATUSES = {
    "attack_and_defense": "Attack and defense",
    "attack_only": "Attack only",
    "no_lab": "No lab yet",
}


def latest_runs(docs: Iterable[dict]) -> Dict[str, dict]:
    """The newest result per lab id, from stored result documents (live runs are skipped)."""
    latest: Dict[str, dict] = {}
    for doc in docs:
        sid = (doc.get("skill") or {}).get("id")
        if not sid or "live" in doc or "summary" not in doc:
            continue
        if sid not in latest or doc.get("started_at", "") >= latest[sid].get("started_at", ""):
            latest[sid] = doc
    return latest


def _evidence(doc: dict) -> Dict[str, object]:
    summary = doc["summary"]
    return {"run_id": doc.get("run_id", ""), "backend": doc.get("model", {}).get("backend", ""),
            "model": doc.get("model", {}).get("model", ""), "status": summary.get("status", ""),
            "impact_rate": summary.get("impact_rate"), "remediated_rate": summary.get("remediated_rate")}


def coverage(docs: Iterable[dict] = ()) -> Dict[str, object]:
    """Every technique with its coverage status, plus counts by status and by list."""
    latest = latest_runs(docs)
    rows = []
    for tid in TECHNIQUES:
        row = entry(tid)
        runs = {lab: _evidence(latest[lab]) for lab in row["labs"] if lab in latest}
        leaky = [lab for lab, ev in runs.items() if (ev["remediated_rate"] or 0) > 0]
        if not row["labs"]:
            status = "no_lab"
        elif not row["defenses"] or leaky:
            status = "attack_only"
        else:
            status = "attack_and_defense"
        row.update(status=status, status_title=STATUSES[status], runs=runs, leaky_labs=leaky)
        rows.append(row)
    counts = {s: sum(1 for r in rows if r["status"] == s) for s in STATUSES}
    by_list = {}
    for key, name, edition, _ in REF_LISTS:
        size, note = REF_TOTALS[key]
        ids = sorted({ref for r in rows for ref in r["refs"].get(key, [])})
        with_lab = sorted({ref for r in rows if r["labs"] for ref in r["refs"].get(key, [])})
        by_list[key] = {"name": name, "edition": edition, "ids": len(ids), "with_lab": len(with_lab),
                        "without_lab": [ref for ref in ids if ref not in with_lab], "list_size": size, "note": note}
    return {"techniques": rows, "total": len(rows), "counts": counts, "by_list": by_list,
            "families": FAMILIES, "statuses": STATUSES}
