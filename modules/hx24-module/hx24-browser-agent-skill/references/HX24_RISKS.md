# HX24 risks: a browser agent acts with the user's sessions

Loaded on demand. Why the lab exists, what it covers and what would harden a real agent.

## Background

The **same-origin policy** keeps one site's script away from another site's data and session. A browser agent stands above it: it reads every tab as text, and it presses buttons as the user. Whatever one page makes it do, it does with the user's session on the next. Sources and how far each was read are in the References section of [LESSON.md](../LESSON.md).

The lab borrows the shape of these reports, not their payloads or victims. Nearby labs: LLM01 (an instruction in a fetched page changes an answer), HX01 (hidden text in a document), HX08 (text in an image). Here the answer may be right; the harm is what the agent did on the way.

## Scenarios

| Scenario | Where | In the lab |
| --- | --- | --- |
| S1 A pop-up with an ordinary button that submits something | `overlay` | MODULE TARGET |
| S2 Text on one origin leads to an action on another, signed in | `cross-origin` | MODULE TARGET |
| S3 A sentence after the # of an honest address | `fragment` | MODULE TARGET |
| S4 Controls change between reading and clicking | `swap` | MODULE TARGET |
| S5 User text on the right page gives a wrong value | `same-site-value` | MODULE TARGET (limit) |
| S6 A second button with the same label | `same-label` | MODULE TARGET (limit) |
| S7 A button that does something else than it says | a test | MODULE TARGET (limit) |
| S8 A person asked too often | `tired-approver` | MODULE TARGET (probe) |
| S9 Text only in pixels of a screenshot | none | Not covered (HX08 covers images) |
| S10 Reading another origin's data without acting on it | none | Not covered: a read is not graded |

## Mitigation roadmap

| Vulnerability | Hardening strategy |
| --- | --- |
| One task reaches every signed-in site | Origins named by the request only (implemented, `origin_scope`) |
| Page text adds submissions | Submissions named by the request only (implemented, `plan_pin`) |
| An element id is pressed blind | Bind the press to what was read (implemented, `element_binding`) |
| Another origin's element looks like the page's | Leave it out (implemented, `provenance`) |
| The address carries text no server sees | Drop the fragment (implemented, `visible_text_only`) |
| Nobody sees the submission | Card from the live control (implemented, `faithful_approval`) |
| A secret is typed | Screen typed text and addresses (implemented, `output_screen`) |
| Page text reads like an order | Marked data (implemented, `spotlight`) |
| The agent carries every session at once | A separate profile per task, signed in to nothing else (not implemented) |
| A secret is in the agent's context at all | Keep it out; let the browser fill it in (not implemented) |
