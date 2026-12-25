# PatchPriority (UBI-EC27-34)

Vulnerability prioritisation and patch planner. See docs/ for design notes.

## Run
```
cp .env.example .env      # then edit the dummy values
docker compose up --build
```
- API docs: http://localhost:8000/docs
- Health:   http://localhost:8000/health
- Frontend: http://localhost:5173

Run the pipeline on demand: `docker compose --profile pipeline run --rm pipeline`

## Test
```
pip install -r backend/requirements.txt pytest pytest-cov httpx ruff
pytest
```
# PatchPriority (`UBI-EC27-34`) — Vulnerability Prioritisation & Patch Planner

PatchPriority combines NVD CVE 2.0 records, CISA Known Exploited Vulnerabilities (KEV), and synthetic asset/finding data to prioritize vulnerabilities by real exploitation and asset risk, draft SLA-aware patch plans via an agent, and enforce Change Advisory Board (CAB) approval with audit logging[cite: 6, 7, 8, 9].

## Tech Stack
- **Frontend:** React + Vite
- **Backend:** FastAPI (Python), SQLAlchemy, Pydantic
- **Database:** PostgreSQL 16 + `pgvector`
- **AI / Data:** Local Ollama, `sentence-transformers`, LangGraph, Bronze/Silver/Gold pipeline[cite: 8, 9, 10]
- **DevOps:** Docker Compose, GitHub Actions CI, Ruff[cite: 10]

## Setup & Run (Local Docker Compose)
1. Copy `.env.example` to `.env` and set non-default secrets locally (never commit `.env`):
   ```powershell
   Copy-Item .env.example .env