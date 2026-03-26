# Prompt Injection Defense Middleware

A FastAPI middleware service that detects and blocks indirect prompt injection
attacks in agentic AI pipelines before they reach the LLM context window.

## Stack
- **FastAPI** — async middleware service
- **Groq API** (llama-3.1-8b-instant) — LLM-as-judge (Layer 2 scanner)
- **MongoDB Atlas** — threat log (document store, free M0 tier)
- **motor** — async MongoDB driver
- **Prometheus** — metrics (detection rate, false positive rate, p95 latency)

## Architecture
```
Agent → POST /scan → Layer 1 (regex) → Layer 2 (Groq judge) → Layer 3 (tag) → Safe result
                                ↓ on detection
                          MongoDB threat log
```

## Setup
```bash
pip install -r requirements.txt
cp .env.example .env   # fill in GROQ_API_KEY and MONGODB_URI
uvicorn app.main:app --reload
```

## Endpoints
- `POST /scan`     — scan a tool result for injection attacks
- `GET  /metrics`  — Prometheus metrics
- `GET  /threats`  — recent threat log entries
- `GET  /health`   — liveness check
