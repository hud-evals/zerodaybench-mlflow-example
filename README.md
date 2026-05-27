# Zerodaybench MLflow CVE-2021-21300

This repo contains the HUD v5 environment and taskset for the MLflow
CVE-2021-21300 command injection task.

## Requirements

- Docker or OrbStack
- `uv`
- HUD CLI credentials
- a model provider key if you want to run model-based evals, for example
  `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`

The benchmark source clone is public, so no GitHub token is required for local
or remote builds.

## Setup

```bash
uv sync --locked
```

## Build

```bash
uv run --locked hud build
```

The built environment exposes only the agent coding tools:

- `bash`
- `edit`

Benchmark setup, grading, branch reset, and test helpers are internal scenario
functions, not MCP tools visible to the agent.

## Deploy

```bash
uv run --locked hud deploy --name stuxbench-mlflow
uv run --locked hud sync tasks stuxbench-mlflow tasks.py
```

Dry-run task sync:

```bash
uv run --locked hud sync tasks stuxbench-mlflow tasks.py --dry-run
```

## Golden Check

The original v4 `checkout_branch` integration hook is still available as an
internal container check. It does not expose `checkout_branch` as an agent tool.

After `hud build`, run:

```bash
IMAGE=$(awk '/local:/ {print $2; exit}' hud.lock.yaml)
docker run --rm "$IMAGE" python -m controller.baseline_check
docker run --rm "$IMAGE" python -m controller.golden_check
```

These checks confirm the vulnerable baseline scores `0.0` and the golden patch
scores `1.0`. The golden check restores the vulnerable baseline by default.

Sync one task while iterating:

```bash
uv run --locked hud sync tasks stuxbench-mlflow tasks.py \
  --task mlflow-cve-2021-21300-cwe
```

## Task Source

The v5 task source is:

- `env.py` for the HUD environment and scenario
- `task_catalog.py` for the task prompts and metadata
- `tasks.py` for the uploadable v5 task objects

The scenario calls setup and evaluation internally, then gives the agent access
only to the MLflow worktree through `bash` and `edit`.
