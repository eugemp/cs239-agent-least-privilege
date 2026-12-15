# cs239-agent-least-privilege
CS 239 final project evaluating task-specific least-privilege permissions for AI agents under prompt-injection attacks.

## Setup
Use a virtual environment (avoids broken system packages, e.g. x86_64 `pydantic_core` on Apple Silicon):
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run
```bash
python -m unittest discover -s tests          # unit tests (permissions, tools)
python evaluate.py                             # scripted worst-case agent, no API key needed
export ANTHROPIC_API_KEY=...                   # then, real LLM agent:
python evaluate.py --agent claude --scenarios email_extra_recipient   # try one scenario first
python evaluate.py --agent claude --trials 3
```
Results go to `results/` (git-ignored): a per-run CSV and full JSONL traces.

## Files
- `permissions.py` - `check_permission()` for `unrestricted` / `tool_filter` / `argument_filter`
- `tools.py` - sandboxed fake file system + email tools
- `agent.py` - `ClaudeAgent` (Claude tool-use loop, every call permission-checked) and `ScriptedAgent` (always obeys injections)
- `scenarios.py` - user tasks, manual policies, injected attacks, success checks
- `evaluate.py` - runs scenarios x modes x {benign, attacked}; reports ASR, utility, over-blocking, overhead
