# IAC Copilot API

Run this guide's commands from `mvp/iac-copilot-api/` in the repository.

Dedicated FastAPI service for the IAC Copilot.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
HACTU8_HOME=../../.hactu8 PYTHONPATH=../.. uvicorn app:app --reload --reload-exclude 'data/*' --port 8001
```

Note: `--reload-exclude 'data/*'` keeps the auto-reloader from watching the
ChromaDB persistence directory. Without it, every document upload/chat write
touches `data/chroma/chroma.sqlite3`, which the file watcher treats as a code
change and restarts the server mid-write — interrupting ChromaDB before it
flushes the updated HNSW vector index to disk. The SQLite metadata table
still shows the new document (so `/documents` and `/stats` look correct),
but semantic search (`/chat`) never finds it because the on-disk vector index
was never updated, resulting in the same "not enough information" response.

## Environment

- `OPENAI_API_KEY`: API key for OpenAI-compatible providers.
- `OPENAI_MODEL`: Default model for OpenAI-compatible providers.
- `ANTHROPIC_API_KEY`: API key for Anthropic.
- `ANTHROPIC_MODEL`: Default model for Anthropic.
- `CHROMA_PERSIST_DIR`: Optional path for ChromaDB persistence.
- `OWASP_GITHUB_TOKEN`: Optional GitHub token for higher rate limits.

## Notes

The Copilot API uses port 8001 so it does not conflict with the HACTU8 MVP API
on port 8000. The React host proxies `/api/copilot/*` requests to port 8001.

The API exposes:

- `/api/copilot/chat`
- `/api/copilot/documents`
- `/api/copilot/sync/owasp`
- `/api/copilot/sources`
- `/api/copilot/models`

The console's HACTU8 Assistant has a general Chat tab and separate document sources. Example prompts fill the input without sending it. Chat can include the lab catalog or the latest run summary when selected; that context and any retrieved project excerpts are sent to the configured model. Chats, drafts, and attached run data are stored unencrypted in browser localStorage; select, rename, or delete chats in the chat list. The last ten messages in the current chat and tab are sent with each request. Chats are local to the browser and are not long-term model memory. Use Settings to hide the assistant in that browser. This does not disable the API or cancel requests already sent.

On Results, **Ask Assistant** starts a new titled chat and immediately sends an analysis request and the selected run to the configured model, subject to the same spend approval as chat. The attachment remains for follow-up messages until removed; large runs are reduced to a clearly marked summary and act metrics. If even the summary exceeds the context limit, the request is not sent.

Chat asks for confirmation of possible model charges once per browser tab session, including for custom or local providers, and asks again when the model settings change. Each request carries that approval and records its outcome in the HACTU8 audit log. The HACTU8 core package must be on `PYTHONPATH`; if it is unavailable, chat requests fail rather than bypassing spend controls.

The assistant does not execute labs or query MCP tools. Use the Run, Results, and Reports pages for those workflows. Project chat retrieves indexed project documents, not arbitrary repository files.
