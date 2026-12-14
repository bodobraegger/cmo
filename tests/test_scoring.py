"""The scoring check: for each task and seed, the oracle scores 1.0 and every degenerate policy scores 0.0.

Needs Docker and the image cmo-base:1. Run: uv run python tests/test_scoring.py
"""

import sys

from cmo.env import Environment, score
from cmo.tasks import registry

SEEDS = [0, 1]


def play(task, seed, actions):
    with Environment(task) as environment:
        environment.reset(seed)
        for action in actions:
            result = environment.step(action)
            if result.done:
                return result
    raise AssertionError(f"{task.name}: policy ended without a submit action")


def main(selected: list[str]) -> None:
    assert score({"a": True, "b": False}, {}) == 0.5
    assert score({"a": True}, {"service": False}) == 0.0
    failures = []
    for name, task in registry().items():
        if selected and name not in selected:
            continue
        for seed in SEEDS:
            policies = {"oracle": (task.oracle(task.generate(seed)), 1.0)}
            policies |= {name: (actions, 0.0) for name, actions in task.degenerate(task.generate(seed)).items()}
            for policy, (actions, expected) in policies.items():
                result = play(task, seed, actions)
                status = "ok" if result.reward == expected else "FAIL"
                print(f"{status:4} {task.name:14} seed={seed} {policy:20} reward={result.reward:.2f} "
                      f"checkpoints={result.info['checkpoints']} health={result.info['health']}")
                if result.reward != expected:
                    failures.append(f"{task.name} seed={seed} {policy}: expected {expected}, got {result.reward}")
    if failures:
        sys.exit("\n".join(["FAILED:", *failures]))
    print("all policies scored as expected")


if __name__ == "__main__":
    main(sys.argv[1:])
