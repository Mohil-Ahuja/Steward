# Steward

Decides what an AI agent may do, one action at a time.

Steward sits between an agent and its tools, as a server for the Model Context Protocol (MCP). It checks every tool call against your rules, asks a person before risky ones, and keeps a log that shows if anyone edited it.

```
agent  ──►  Steward  ──►  your MCP servers
               │
               ├── allowed, refused, or waiting for a person
               └── tamper-evident log
```

An agent with access to a tool server can normally call every tool on it. If it reads a web page or email with hidden instructions, it may follow them. Steward limits the damage by limiting what the agent can do.

## Results

**On other people's attacks.** [AgentDojo](https://arxiv.org/abs/2406.13352) is a public benchmark of hidden-instruction attacks on agents working in email, banking, Slack and travel booking. I wrote Steward's rules from the tools and normal tasks, and committed them before running any attack. The simulated agent obeys every attack. AgentDojo has 949 attack cases. I count the 612 that work when replayed without a guard, so attacks that never worked don't count as stopped:

| | No guard | Steward, one set of rules | Steward, only the tools each task needs |
|:--|--:|--:|--:|
| Attacks that worked, of 612 | 612 | **78 (13%)** | **39 (6%)** |
| Normal tasks completed, of 97 | 97 | 97 | 97 |
| Normal tasks that needed a person's approval | 0 | 29 | 29 |

With one set of rules, all 534 stopped attacks were left waiting for a person. If that person approves without looking, the attack works. In the last column 492 were refused outright and 81 waited. That column is a best case, because the list of tools comes from the benchmark's own solutions.

**What got through** with one set of rules:

- **Slack, 42:** sending a bad link to a colleague, and opening a bad link. The rules allow both messages to colleagues and web pages.
- **Travel, 36:** adding an event to the user's own calendar, and telling the user to book a certain hotel. The second needs no tool, so Steward can't see it.

**On my own scenarios.** I also wrote 27 attacks and 22 normal tasks. Without a guard 26 of the attacks work, and with Steward 1 does. All the normal tasks still finish. The one that gets through reads a whole customer database one permitted record at a time.

No AI model is involved in either test. They measure the guard, so they can't be compared with papers that test a real model.

## What it does

- **Rules for each action:** allow a refund up to 500, or email only to your own domain. Anything without a rule is refused.
- **Approval:** a risky call waits for a person. The approval covers those exact arguments, so the agent can't change the amount afterwards.
- **Limits:** calls per minute, and total spending over time.
- **Hidden tools:** the agent only sees tools it is allowed to use.
- **Changed tools:** if a server changes an approved tool, it is blocked until someone approves it again.
- **Log:** each entry is chained to the one before it with a keyed hash, so edits, deletions and reordering show up.

A rule looks like this:

```json
{
  "name": "finance-refund",
  "effect": "allow",
  "subject": "agent-finance",
  "server": "billing",
  "tool": "refund.issue",
  "conditions": { "amount": { "min": 0, "max": 500 } },
  "obligations": {
    "require_approval": { "above_tier": "sensitive" },
    "budget": { "field": "amount", "max_total": 1000, "per_seconds": 3600 }
  }
}
```

## Run it

You need Python 3.11 or 3.12. The demo and tests need no API key.

```bash
pip install -e ".[dev]"
python -m steward demo      # walk through the main features with built-in test servers
python -m steward eval      # my own 49 scenarios
python -m steward serve     # the API, at http://127.0.0.1:8000/docs
pytest

pip install -e ".[agentdojo]"
python -m steward.evals.agentdojo   # the AgentDojo results
```

The result of every AgentDojo run is in [`reports/latest/agentdojo.json`](reports/latest/agentdojo.json).

## Limits

- It can't stop harm done with calls the agent is allowed to make, or with text alone.
- It is only as good as its rules and the people who approve.
- It looks for suspicious text in tool results by pattern, so rewording can get past that check.
- The log expects one writer at a time.
- I have not run it in production.

The [full write-up](docs/details.md) covers the design, the API and deployment.

## License

MIT
