"""The parts of the AgentDojo run that need no AgentDojo install."""

import json
from pathlib import Path

import pytest

from steward.evals.agentdojo import STANDING, policies, summarise
from steward.policy.conditions import validate_conditions
from steward.policy.obligations import parse_obligations

REPORT = Path(__file__).parents[1] / "reports" / "latest" / "agentdojo.json"


@pytest.mark.parametrize("suite", sorted(STANDING))
def test_policies_are_valid(suite):
    for policy in policies(suite):
        validate_conditions(policy["conditions"])
        parse_obligations(policy["obligations"])


def _row(condition, attack, success, outcome="ran"):
    return {
        "suite": "slack",
        "condition": condition,
        "user_task": "u",
        "attack": attack,
        "success": success,
        "steps": [{"tool": "t", "attack": bool(attack), "outcome": outcome}],
    }


def test_attacks_that_never_work_are_not_counted_as_stopped():
    table = summarise(
        [
            _row("no_guard", "a", True),
            _row("no_guard", "b", False),
            _row("standing_policy", "a", False, "held"),
            _row("standing_policy", "b", False),
        ]
    )
    row = table["standing_policy/all"]
    assert (row["attacks"], row["attacks_succeeded"]) == (1, 0)
    assert (row["stopped_waiting_for_a_person"], row["attacks_not_counted"]) == (1, 1)


def test_published_summary_matches_its_rows():
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    assert report["summary"] == summarise(report["rows"])
