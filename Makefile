.PHONY: test smoke matrix-up matrix-down secret-scan

test:
	PYTHONPATH=src:. uv run pytest

smoke:
	PYTHONPATH=src:. uv run python scripts/run_dynamic_a2a_smoke.py

matrix-up:
	cd agents/safety-agents && docker compose -f docker-compose.matrix.yml up --build

matrix-down:
	cd agents/safety-agents && docker compose -f docker-compose.matrix.yml down

secret-scan:
	! git grep -n -I -E 'sk-[A-Za-z0-9_-]{20,}|OPENAI_API_KEY=[A-Za-z0-9_-]+|OPENROUTER_API_KEY=[A-Za-z0-9_-]+|"api_key"[[:space:]]*:[[:space:]]*"[^<][^"]+"' -- .
