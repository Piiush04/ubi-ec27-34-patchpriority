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
