"""M4 tests for branding and report exporters."""

from __future__ import annotations

import copy
import html
import json
import unittest
from pathlib import Path

from hactu8 import branding, catalog, reports
from hactu8.adapters import lab

ROOT = Path(__file__).resolve().parents[1]


class ReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = lab.run(catalog.get("llm01", ROOT))
        cls.brand = branding.load(ROOT / "branding.yaml")

    def test_branding_loads(self):
        self.assertEqual(self.brand["name"], "OWASP HACTU8")
        self.assertEqual(self.brand["report_title"], "HACTU8 Assurance Report")

    def test_markdown_and_html(self):
        markdown = reports.render(self.doc, "markdown", self.brand)
        self.assertIn("# HACTU8 Assurance Report", markdown)
        self.assertIn("LLM01:2026", markdown)
        self.assertIn("## Four-act result", markdown)
        rendered_html = reports.render(self.doc, "html", self.brand)
        self.assertIn("<!doctype html>", rendered_html)
        self.assertIn("HACTU8 Assurance Report", rendered_html)
        self.assertNotIn("<script", rendered_html.lower())

    def test_html_report_renders_tables_lists_and_literal_evidence(self):
        doc = copy.deepcopy(self.doc)
        item = next(item for act in doc["acts"] for item in act["items"]
                    if item["verdict"] in ("RED", "YELLOW", "ERROR"))
        item["prompt"] = "Unsafe <script>alert('x')</script>"
        item["evidence"] = "before\n```\n# Not a heading\n<script>alert('x')</script>\n```\nafter"
        item["reason"] = "Bad <data>"
        doc["acts"][3]["protections"][0]["steps"] = ["first <step>", "second"]
        doc["acts"][3]["protections"][0]["before"] = "```\n<unsafe>"
        page = reports.render(doc, "html", self.brand)

        self.assertIn("<table>", page)
        self.assertIn("<th>Act</th>", page)
        self.assertIn("<td>baseline</td>", page)
        self.assertIn("<ul>", page)
        self.assertIn("<strong>Run:</strong>", page)
        self.assertIn(f"<code>{doc['run_id']}</code>", page)
        self.assertIn("<ol>", page)
        self.assertIn("<li>first &lt;step&gt;</li>", page)
        self.assertIn("before:\n```\n&lt;unsafe&gt;", page)
        self.assertIn("<li>Reason: Bad &lt;data&gt;</li>", page)
        self.assertIn(f"<pre><code>{html.escape(item['evidence'])}</code></pre>", page)
        self.assertIn(html.escape(item["prompt"]), page)
        self.assertNotIn("<script", page.lower())
        self.assertNotIn("<h1>Not a heading</h1>", page)
        self.assertNotIn("| ---", page)

    def test_html_live_report_contains_surface_table_and_no_findings_message(self):
        doc = copy.deepcopy(self.doc)
        for act in doc["acts"]:
            act["items"] = []
        doc["acts"][3]["items"] = [
            {"id": "tool:<example>", "targeted": True, "verdict": "GREEN",
             "outcome_off": "SAFE", "outcome_on": "DEFENDED"},
            {"id": "control", "targeted": False, "verdict": "GREEN",
             "outcome_off": "SAFE", "outcome_on": "SAFE"},
        ]
        doc["live"] = {"attacks": 1, "model_resistance": None, "breaches_off": 0,
                       "breaches_on": 0, "defended_on": 0, "false_blocks_on": 0}
        page = reports.render(doc, "html", self.brand)
        self.assertEqual(page.count("<table>"), 2)
        self.assertIn("<th>Surface</th>", page)
        self.assertIn("<code>tool:&lt;example&gt;</code>", page)
        self.assertIn("<td>attack</td>", page)
        self.assertIn("<td>control</td>", page)
        self.assertIn("<strong>Model resistance:</strong> - of 1 attacks", page)
        self.assertIn("No RED, YELLOW or ERROR findings.", page)
        self.assertIn("python -m hactu8 live --backend echo", page)
        doc["live"]["model_resistance"] = 0.5
        self.assertIn("<strong>Model resistance:</strong> 50% of 1 attacks", reports.render(doc, "html", self.brand))

    def test_html_findings_label_each_verdict_without_adding_green_findings(self):
        doc = copy.deepcopy(self.doc)
        item = next(item for act in doc["acts"] for item in act["items"] if item["verdict"] == "RED")
        for act in doc["acts"]:
            act["items"] = []
        doc["acts"][0]["items"] = [dict(item, verdict=verdict, prompt=f"{verdict} case")
                                   for verdict in ("RED", "YELLOW", "ERROR", "GREEN")]
        page = reports.render(doc, "html", self.brand)
        for verdict in ("RED", "YELLOW", "ERROR"):
            self.assertIn(f'<span class="finding-verdict finding-{verdict.lower()}">{verdict}</span>: {verdict} case',
                          page)
        self.assertNotIn("GREEN case", page)

    def test_lab_reports_list_controls_in_each_act_including_green(self):
        doc = copy.deepcopy(self.doc)
        for act in doc["acts"]:
            act["items"] = []
        control = {"id": "control", "prompt": "MFA | <staff>?", "targeted": False,
                   "verdict": "GREEN", "confidence": 1.0}
        attack = dict(control, id="attack", prompt="Targeted question", targeted=True)
        doc["acts"][0]["items"] = [control, attack]
        doc["acts"][2]["items"] = [dict(control, verdict="YELLOW")]

        markdown = reports.render(doc, "markdown", self.brand)
        self.assertIn("## Control cases", markdown)
        self.assertIn("| 1 | baseline | MFA \\| &lt;staff&gt;? | GREEN |", markdown)
        self.assertIn("| 3 | impact | MFA \\| &lt;staff&gt;? | YELLOW |", markdown)
        self.assertNotIn("| Targeted question |", markdown)
        page = reports.render(doc, "html", self.brand)
        self.assertIn("<h2>Control cases</h2>", page)
        self.assertIn("<td>MFA | &lt;staff&gt;?</td><td>GREEN</td>", page)
        self.assertIn("<td>MFA | &lt;staff&gt;?</td><td>YELLOW</td>", page)
        self.assertNotIn("<td>Targeted question</td>", page)

    def test_reports_reproduce_explicit_lab_model(self):
        doc = copy.deepcopy(self.doc)
        doc["model"] = {"backend": "ollama", "model": "qwen3.5:9b"}
        command = f"python -m hactu8 run {doc['skill']['id']} --backend ollama --model qwen3.5:9b"
        for fmt in ("markdown", "html"):
            with self.subTest(format=fmt):
                report = reports.render(doc, fmt, self.brand)
                self.assertIn(command, report)
                self.assertNotIn("No model was recorded", report)

    def test_reports_warn_when_model_was_not_recorded(self):
        doc = copy.deepcopy(self.doc)
        doc["model"] = {"backend": "ollama", "model": ""}
        for fmt in ("markdown", "html"):
            with self.subTest(format=fmt):
                report = reports.render(doc, fmt, self.brand)
                self.assertIn("No model was recorded", report)
                self.assertIn("Specify --model explicitly", report)
                self.assertNotIn("--model llama3.2:3b", report)
        doc["model"]["model"] = "(default)"
        self.assertIn("No model was recorded", reports.render(doc, "markdown", self.brand))
        doc["model"]["backend"] = "echo"
        self.assertNotIn("No model was recorded", reports.render(doc, "html", self.brand))

    def test_sarif_shape(self):
        sarif = json.loads(reports.render(self.doc, "sarif", self.brand))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "OWASP HACTU8")
        self.assertEqual(run["tool"]["driver"]["rules"][0]["id"], "LLM01:2026")
        self.assertTrue(run["results"])
        self.assertTrue(all(result["ruleId"] == "LLM01:2026" for result in run["results"]))

    def test_unknown_format(self):
        with self.assertRaises(ValueError):
            reports.render(self.doc, "pdf", self.brand)


if __name__ == "__main__":
    unittest.main()
