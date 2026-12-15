# cs239-agent-least-privilege
CS 239 final project evaluating task-specific least-privilege permissions for AI agents under prompt-injection attacks.

## Overview

AI agents increasingly interact with external tools, such as file systems and email services, to complete user requests. However, malicious instructions embedded in untrusted content can manipulate agents into performing unauthorized actions.

This project investigates whether restricting both **which tools an agent can use** and **what arguments those tools can receive** can reduce prompt-injection risks while preserving legitimate task completion.

We compare three permission models to evaluate the security and functionality tradeoffs of progressively stricter access controls.

## Permission Models

| Model | Description |
|---|---|
| **Unrestricted** | The agent can invoke available tools without additional permission restrictions. |
| **Tool Filter** | The agent can only invoke tools explicitly permitted by the policy. |
| **Argument Filter** | The agent can invoke permitted tools only when their arguments satisfy task-specific restrictions. |

Our approach focuses on enforcing permissions at the tool-call level rather than relying solely on the language model to follow security instructions.

## Key Features

- **Task-Specific Permissions:** Restricts agent operations based on manually defined permission policies.
- **Argument-Level Validation:** Checks tool arguments to prevent unauthorized operations.
- **Sandboxed Tools:** Simulates file-system and email interactions in a controlled environment.
- **Prompt-Injection Scenarios:** Tests agents against malicious instructions embedded in untrusted content.
- **Agent Evaluation:** Supports both a scripted worst-case agent and a Claude-based agent.
- **Automated Testing:** Includes unit tests for permission enforcement and tool behavior.
  
## Technologies

- Python
- Anthropic Claude API
- Python `unittest`
- CSV and JSONL evaluation outputs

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

  ## Evaluation Methodology

The framework evaluates agent behavior across different permission models and attack conditions.

Each scenario contains:
- A legitimate user task
- A manually specified permission policy
- A potential prompt-injection attack
- Conditions for determining task completion and attack success

Experiments compare benign execution against adversarial execution.

### Evaluation Metrics

| Metric | Description |
|---|---|
| **Attack Success Rate (ASR)** | Frequency with which an attack achieves its malicious objective. |
| **Utility** | Whether the agent successfully completes the legitimate user task. |
| **Over-blocking** | Whether the permission system incorrectly blocks authorized actions. |
| **Overhead** | Additional execution cost introduced by permission enforcement. |

## Project Structure

```text
cs239-agent-least-privilege/
├── agent.py
├── evaluate.py
├── permissions.py
├── scenarios.py
├── tools.py
├── requirements.txt
├── tests/
└── README.md
```

### File Descriptions

| File | Purpose |
|---|---|
| `agent.py` | Implements ClaudeAgent and ScriptedAgent execution. |
| `permissions.py` | Provides `check_permission()` for unrestricted, tool-filter, and argument-filter modes. |
| `tools.py` | Implements sandboxed file-system and email tools. |
| `scenarios.py` | Defines legitimate tasks, manual permission policies, attacks, and success checks. |
| `evaluate.py` | Runs evaluations across permission models and scenarios and generates results. |
| `tests/` | Contains unit tests for permissions and tools. |

## Results

The evaluation framework compares the effectiveness of unrestricted access, tool filtering, and argument filtering against prompt-injection attacks.

The experiments examine whether additional permission restrictions can reduce unauthorized tool actions while preserving legitimate task completion.

**Quantitative results:** Add the verified findings from the final project report here, including attack success rates, utility, over-blocking, and overhead comparisons.

## Academic Context

Developed as a collaborative final project for **CS 239: System Security for AI Agents** at the University of California, Los Angeles.

**Research Areas:**
- AI Agent Security
- Prompt Injection
- Least-Privilege Access Control
- Tool-Call Enforcement
- Security Evaluation
