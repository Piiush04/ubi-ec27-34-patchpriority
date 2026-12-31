# ADR-002: Use Local Ollama and sentence-transformers by Default

- **Status:** Accepted
- **Date:** 2026-12-15 (updated 2026-12-30)

## Context
Both the RAG assistant and the Patch Planning Agent need embeddings and an LLM. The assignment must work with **zero paid APIs** and must not send internal asset/finding data to external services.

## Options Considered
1. **Local Ollama + Local `sentence-transformers`:** Run a small local model (`qwen2.5:3b`) via Ollama and create 384-dimension embeddings on CPU with `sentence-transformers/all-MiniLM-L6-v2`.
2. **External Paid LLM/Embedding APIs:** Call OpenAI/Anthropic/etc. over the internet.

## Decision
Use **local Ollama (`qwen2.5:3b`, `temperature=0.0`)** for generation and tool calling, and **`sentence-transformers/all-MiniLM-L6-v2` (384-d, normalized, CPU)** for embeddings. All URLs/models are set via environment variables.

## Trade-offs
- **Pros:** Zero cost, private (data stays local), works offline once the model is downloaded, and `qwen2.5:3b` supports both text completion and tool calling.
- **Cons:** Slower on CPU than cloud GPUs (first cold load takes extra seconds). We handled this with lazy caching (`@lru_cache`), `timeout_seconds=180` on the agent loop, and `num_predict=900` so recommendations do not get cut off.
