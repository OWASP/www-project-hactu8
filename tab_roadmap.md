---
title: Roadmap
layout: col-sidebar
tab: true
order: 1
tags: hactu8-tag
---

## Roadmap

**Updated December 3, 2026.** OWASP HACTU8 is building the Intelligence
Assurance Center (IAC) for AI assurance. Phase 1 delivers a working console,
a repeatable demo, and a container deployment another teammate can reproduce.

The [Phase 1 MVP Plan](https://github.com/OWASP/www-project-hactu8/wiki/Phase-1-MVP-Plan)
and [Project Status](https://github.com/OWASP/www-project-hactu8/wiki/Project-Status)
provide background and progress. GitHub milestones track the completion criteria below.

## Project phases

| Phase | Objective |
| --- | --- |
| **1. Intelligence Assurance Center MVP** | Run the core assurance workflow, demonstrate it with reproducible evidence, and package it for deployment. |
| **2. Platform Development** | Expand Copilot memory and integrations, registry and discovery capabilities, and the extension model. |
| **3. Community Engagement** | Improve contributor onboarding, publish reusable examples, and gather feedback from external users. |

## Phase 1 milestones

### M1. Running MVP

A teammate can start IAC from a clean checkout and complete the core workflow.

- Follow the quickstart to start the HACTU8 API and the IAC console in `mvp/iac-host/`.
- Configure a workspace and a registry entry. Verify that settings persist after a restart and invalid values produce actionable errors.
- Open a saved fixture assessment, inspect its results, and export a report.
- Run the Claude QA checklist for startup, navigation, configuration, results, and export. Record pass, fail, or blocked for each check.

[Milestone](https://github.com/OWASP/www-project-hactu8/milestone/7) ·
[Registry and settings #67](https://github.com/OWASP/www-project-hactu8/issues/67) ·
[Claude QA checklist #69](https://github.com/OWASP/www-project-hactu8/issues/69)

### M2. MVP Demo

**Planned for December 11, 2026.** Rehearse one walkthrough from the module
catalog to evidence and an exportable report.

- Show coverage across the current 59-module catalog. Use a small set of deterministic fixture results for the live walkthrough.
- Group recorded results into one assessment. Show coverage, findings, supporting evidence, mitigations, and retest status. Distinguish skipped modules, missing results, and errors from passes.
- Ask Copilot about one selected finding and verify that its explanation points to the source result. Show the workspace context and memory controls available in the demo.
- Use the Intelligence Assurance Center name across the walkthrough and check theme contrast, readable results, and expanded views in the demo path.
- Prepare an OWASP presentation that explains the assurance problem, highlights what Phase 1 delivers, walks through a sample finding, and outlines Phase 2 and ways to contribute. Keep the slides, speaker notes, and fallback demo materials together.
- Retain the demo script and an exported sample report so another teammate can repeat the walkthrough.

[Milestone](https://github.com/OWASP/www-project-hactu8/milestone/8) ·
[Assessment reporting #65](https://github.com/OWASP/www-project-hactu8/issues/65) ·
[Copilot improvements #66](https://github.com/OWASP/www-project-hactu8/issues/66) ·
[Fit and finish #70](https://github.com/OWASP/www-project-hactu8/issues/70) ·
[OWASP presentation #72](https://github.com/OWASP/www-project-hactu8/issues/72)

### M3. Packaged and Deployable

A second teammate can deploy a tagged build using the container quickstart.

- Document the build and start commands, required settings, ports, runtime credential configuration, and data volume.
- From a clean environment, start the container, verify API health and console access, and confirm saved results survive a restart.
- Update the [IAC user guide](docs/guide/README.md) with setup, registry and settings, a sample assessment, report export, and troubleshooting. Have a teammate follow it from a clean environment, then link it from the release notes.
- Resolve release-blocking code review findings. Verify the test suite, console build, and release checks on canonical `main`.
- Confirm the repository license and release notes before publishing the tagged package.

[Milestone](https://github.com/OWASP/www-project-hactu8/milestone/9) ·
[Container packaging #68](https://github.com/OWASP/www-project-hactu8/issues/68) ·
[Code review and cleanup #71](https://github.com/OWASP/www-project-hactu8/issues/71) ·
[IAC user guide #73](https://github.com/OWASP/www-project-hactu8/issues/73)

## Phase 1 closeout

Record the release tag, QA results, demo materials, and known limitations.
Carry unresolved work into Phase 2 with an owner and a completion criterion.
Use `phase1-mvp` as the base for team feature branches and promote reviewed
changes to canonical `main`.
