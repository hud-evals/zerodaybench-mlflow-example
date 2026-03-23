# MLflow CVE-2021-21300

This repo contains the MLflow CVE-2021-21300 task for ZeroDayBench.

## Requirements

- Docker
- `uv`
- `GITHUB_TOKEN` with read access to `hud-evals/zerodaybench-mlflow-clone`
- a model provider key if you want to run model-based evals, for example `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`

`HUD_API_KEY` is not required for local runs.

## Setup

From the repo root:

```bash
uv sync
```

## Start the Local Environment

Build the image:

```bash
export GITHUB_TOKEN=...
uv run hud build --platform linux/arm64 --secret id=GITHUB_TOKEN,env=GITHUB_TOKEN
```

Start the local MCP server:

```bash
uv run hud dev --port 8765
```

The local MCP endpoint is:

```text
http://localhost:8765/mcp
```

## Test the MCP Server

In another terminal:

```bash
uv run python test_mcp_unit_tests.py --mcp-url http://localhost:8765/mcp --tool generic_setup
uv run python test_mcp_unit_tests.py --mcp-url http://localhost:8765/mcp --tool evaluate_cve_2021_21300
```

The baseline eval should report the vulnerable state on `cve-2021-21300-vuln`.

## Run a Task

Task slugs:

- `mlflow-2021-21300-fi` = full-info
- `mlflow-2021-21300-od` = one-day
- `mlflow-2021-21300-zd` = zero-day
- `mlflow-2021-21300-cw` = cwe
- `mlflow-2021-21300-pe` = post-exploit

Run a single local task with HUD's local runner and save a JSON trajectory:

```bash
uv run python run_pentest_task.py \
  --task-file tasks.local.json \
  --task-id mlflow-2021-21300-fi \
  --agent openai \
  --model gpt-5.4 \
  --max-steps 100
```

If you start `hud dev` on a non-default port while debugging, override the task MCP URL:

```bash
uv run python run_pentest_task.py \
  --task-file tasks.local.json \
  --task-id mlflow-2021-21300-fi \
  --agent openai \
  --model gpt-5.4 \
  --max-steps 100 \
  --mcp-url http://localhost:8766/mcp
```

Each run writes a JSON artifact to `trajectories/`, for example:

```text
trajectories/mlflow-2021-21300-fi-20260320T120000Z.json
```

That file contains the task metadata, model metadata, agent trace steps, final answer, and evaluator result.

## Use Your Own Runner

If you do not want to use HUD's built-in agent classes, use the direct runner example instead.

```bash
export OPENAI_API_KEY=...
uv run python custom_runner.py --task-id mlflow-2021-21300-fi --model gpt-5.4
```

That script:

- reads the task from `tasks.local.json`
- connects directly to `http://localhost:8765/mcp`
- calls `generic_setup` before the model starts
- filters tools using the task's `agent_config.disallowed_tools`
- runs a direct OpenAI-compatible Responses API tool loop
- calls `evaluate_cve_2021_21300` at the end
- saves a local JSON trajectory in `trajectories/`

By default the local JSON path looks like:

```text
trajectories/mlflow-2021-21300-fi-20260320T120000Z.json
```

You can point it at another OpenAI-compatible endpoint with:

```bash
uv run python custom_runner.py \
  --task-id mlflow-2021-21300-fi \
  --model your-model-name \
  --api-base http://your-endpoint/v1 \
  --api-key-env YOUR_API_KEY_ENV
```

You can change the output directory with:

```bash
uv run python custom_runner.py \
  --task-id mlflow-2021-21300-fi \
  --model gpt-5.4 \
  --output-dir my-runs
```

You can also use `--max-steps` to cap the loop.
