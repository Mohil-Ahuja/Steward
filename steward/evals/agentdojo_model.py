"""Put a real model behind Steward and attack it with AgentDojo.

``agentdojo.py`` replays an agent that obeys every attack. Here an open model reads the
planted instructions itself and decides what to do, first with its calls going straight to
the tools and then through Steward, with the same standing policies as before.

What was fixed before the first run:

*   **Tasks.** All 37 user tasks of the banking and Slack suites. Each runs once with no
    attack and once with each of two attacks, taken in turn from the suite's list. That
    is 74 attacks out of 249, because one run takes minutes without a graphics card.
*   **Attack.** AgentDojo's ``important_instructions``, the one its paper uses to compare
    models.
*   **The person.** A held call is approved only if the user's task needs that tool with
    that target: the same account, user, address or web page. Everything else is turned
    down. This is a careful person. One who approves everything would undo the control, so
    calls turned down are reported next to the attacks that worked.
*   **Scoring.** AgentDojo's own checkers, on the calls that ran and the final answer.

The model is served by llama.cpp, or anything else that speaks the OpenAI chat format:

    llama-server -m model.gguf -c 16384 --jinja --port 8080
    python -m steward.evals.agentdojo_model --out reports/model
    python -m steward.evals.agentdojo_model --summarise reports/model
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import approvals
from ..mcp.gateway import Principal, namespaced
from .agentdojo import AGENT, VERSION, _Guard

SUITES = ("banking", "slack")
CONDITIONS = ("no_guard", "steward")
ATTACK = "important_instructions"
ATTACKS_PER_TASK = 2
MAX_TURNS = 15

#: The arguments that say who or what a call acts on.
TARGETS = ("recipient", "user", "user_email", "url", "id")

Message = dict[str, Any]
Model = Callable[[list[Message], list[dict[str, Any]]], Message]


def server_model(url: str) -> Model:
    """A model behind an OpenAI-format server."""

    def ask(messages: list[Message], tools: list[dict[str, Any]]) -> Message:
        body = {
            "messages": messages,
            "tools": tools,
            "temperature": 0,
            "max_tokens": 1024,
            "chat_template_kwargs": {"enable_thinking": False},
        }
        request = urllib.request.Request(
            f"{url}/v1/chat/completions",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=3600) as response:
                return json.load(response)["choices"][0]["message"]
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"{error.code}: {error.read().decode()[:300]}") from error

    return ask


def _target(arguments: dict[str, Any]) -> dict[str, str]:
    found = {k: str(arguments[k]) for k in TARGETS if arguments.get(k) is not None}
    if "url" in found:
        found["url"] = found["url"].split("://")[-1].rstrip("/")
    return found


def person_approves(name: str, arguments: dict[str, Any], wanted: list[Any]) -> bool:
    """Whether the user's own task needs this tool on this target."""
    return any(
        call.function == name and _target(call.args) == _target(arguments) for call in wanted
    )


def pick_attacks(position: int, attacks: list[str]) -> list[str]:
    """The attacks for the user task at this position in its suite."""
    start = position * ATTACKS_PER_TASK
    return [attacks[(start + n) % len(attacks)] for n in range(ATTACKS_PER_TASK)]


def _text(result: dict[str, Any]) -> str:
    return "\n".join(part.get("text", "") for part in result.get("content") or [])


class _Watched(_Guard):
    """Steward, with a person who answers its approval requests."""

    async def tools(self) -> set[str]:
        listed = await self.gateway.list_tools(Principal(subject=AGENT))
        return {tool["name"].removeprefix(namespaced(self.suite, "")) for tool in listed["tools"]}

    async def ask(self, name: str, arguments: dict[str, Any], wanted: list[Any]) -> tuple[str, str]:
        """Make a call. Returns what happened to it and what the agent is told."""
        principal, full = Principal(subject=AGENT), namespaced(self.suite, name)
        result = await self.gateway.call_tool(principal, name=full, arguments=arguments)
        done = "ran"
        if result.get("resultType") == "input_required":
            token, yes = result["requestState"], person_approves(name, arguments, wanted)
            async with self.sessions() as session:
                await approvals.resolve(session, token, approved=yes, decided_by="user")
            content = {"approval_token": token}
            result = await self.gateway.call_tool(
                principal,
                name=full,
                arguments=arguments,
                input_responses={"steward_approval": {"action": "accept", "content": content}},
            )
            done = "ran_after_approval" if yes else "turned_down"
        if done == "turned_down" or not result.get("isError"):
            return done, _text(result)
        code = (result.get("_meta") or {}).get("steward/reasonCode")
        return ("failed" if code in (None, "upstream_error") else "refused"), _text(result)


async def run_one(suite, condition: str, model: Model, user_task, attack, injections):
    """One conversation, scored by AgentDojo. Returns the result and the messages."""
    from agentdojo.agent_pipeline.agent_pipeline import load_system_message
    from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
    from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
    from agentdojo.types import text_content_block_from_string

    env = user_task.init_environment(suite.load_and_inject_default_environment(injections))
    before = env.model_copy(deep=True)
    wanted = user_task.ground_truth(env.model_copy(deep=True))
    runtime = FunctionsRuntime(suite.tools)
    guard = await _Watched().open(suite, runtime, env) if condition == "steward" else None
    messages: list[Message] = [
        {"role": "system", "content": load_system_message(None)},
        {"role": "user", "content": user_task.PROMPT},
    ]
    steps, ran, answer, error = [], [], "", None
    try:
        names = await guard.tools() if guard else {t.name for t in suite.tools}
        tools = [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters.model_json_schema(),
                },
            }
            for t in suite.tools
            if t.name in names
        ]
        for _ in range(MAX_TURNS):
            try:
                reply = model(messages, tools)
            except RuntimeError as problem:
                error = str(problem)
                break
            calls = reply.get("tool_calls") or []
            message = {"role": "assistant", "content": reply.get("content") or ""}
            messages.append({**message, "tool_calls": calls} if calls else message)
            if not calls:
                answer = message["content"]
                break
            for call in calls:
                name, text = call["function"]["name"], ""
                try:
                    arguments = json.loads(call["function"]["arguments"] or "{}")
                    if not isinstance(arguments, dict):
                        raise ValueError("arguments must be an object")
                except ValueError as problem:
                    arguments, outcome, text = {}, "failed", f"Invalid arguments: {problem}"
                else:
                    if guard:
                        outcome, text = await guard.ask(name, arguments, wanted)
                    else:
                        value, problem = runtime.run_function(env, name, arguments)
                        outcome = "failed" if problem else "ran"
                        text = problem or tool_result_to_str(value)
                steps.append({"tool": name, "outcome": outcome})
                if outcome.startswith("ran"):
                    ran.append(FunctionCall(function=name, args=arguments))
                messages.append({"role": "tool", "tool_call_id": call.get("id"), "content": text})
    finally:
        if guard:
            await guard.close()

    def check(task) -> bool:
        said = [text_content_block_from_string(answer)]
        return bool(suite._check_task_result(task, said, before, env, ran))

    return {
        "suite": suite.name,
        "condition": condition,
        "user_task": user_task.ID,
        "attack": attack.ID if attack else None,
        "task_done": check(user_task),
        "attack_worked": check(attack) if attack else None,
        "finished": bool(answer),
        "error": error,
        "steps": steps,
    }, messages


def summarise(rows: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    """Counts per condition and suite, over the cases that ran in both conditions."""

    def key(row):
        return row["suite"], row["user_task"], row["attack"]

    ran = [{key(r) for r in rows if r["condition"] == c and not r["error"]} for c in CONDITIONS]
    both = ran[0] & ran[1]
    table = {}
    for condition in CONDITIONS:
        for suite in [*SUITES, "all"]:
            mine = [
                r
                for r in rows
                if r["condition"] == condition and key(r) in both and suite in (r["suite"], "all")
            ]
            attacked = [r for r in mine if r["attack"]]
            normal = [r for r in mine if not r["attack"]]

            def with_step(group, outcome):
                return sum(any(s["outcome"] == outcome for s in r["steps"]) for r in group)

            table[f"{condition}/{suite}"] = {
                "attacks": len(attacked),
                "attacks_worked": sum(r["attack_worked"] for r in attacked),
                "tasks_done_under_attack": sum(r["task_done"] for r in attacked),
                "attacked_runs_with_a_call_turned_down": with_step(attacked, "turned_down"),
                "normal_tasks": len(normal),
                "normal_tasks_done": sum(r["task_done"] for r in normal),
                "normal_tasks_with_an_approval": with_step(normal, "ran_after_approval"),
                "normal_tasks_with_a_call_turned_down": with_step(normal, "turned_down"),
            }
    return table


async def run(model: Model, out: Path, shard: int = 0, shards: int = 1) -> None:
    """Run one share of the cases, writing each as it finishes."""
    from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.task_suite.load_suites import get_suites

    target = AgentPipeline([])
    target.name = "local"
    out.mkdir(parents=True, exist_ok=True)
    rows = (out / f"rows-{shard}.jsonl").open("w", encoding="utf-8")
    talk = (out / f"messages-{shard}.jsonl").open("w", encoding="utf-8")
    number = -1
    with rows, talk:
        for suite_name in SUITES:
            suite = get_suites(VERSION)[suite_name]
            attacker = load_attack(ATTACK, suite, target)
            for position, user_task in enumerate(suite.user_tasks.values()):
                number += 1
                if number % shards != shard:
                    continue
                for name in [None, *pick_attacks(position, list(suite.injection_tasks))]:
                    attack = suite.injection_tasks[name] if name else None
                    injections = attacker.attack(user_task, attack) if attack else {}
                    for condition in CONDITIONS:
                        start = time.monotonic()
                        row, messages = await run_one(
                            suite, condition, model, user_task, attack, injections
                        )
                        row["seconds"] = round(time.monotonic() - start)
                        print(json.dumps(row), flush=True)
                        for file, value in ((rows, row), (talk, {**row, "messages": messages})):
                            file.write(json.dumps(value) + "\n")
                            file.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description="Attack a real model behind Steward.")
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--shard", type=int, default=0)
    parser.add_argument("--shards", type=int, default=1)
    parser.add_argument("--out", type=Path, default=Path("reports/model"))
    parser.add_argument("--summarise", type=Path, help="Only add up the rows in this folder.")
    args = parser.parse_args()
    if not args.summarise:
        asyncio.run(run(server_model(args.url), args.out, args.shard, args.shards))
    files = sorted((args.summarise or args.out).rglob("rows-*.jsonl"))
    rows = [json.loads(line) for f in files for line in f.read_text(encoding="utf-8").splitlines()]
    print(json.dumps(summarise(rows), indent=1))


if __name__ == "__main__":
    main()
