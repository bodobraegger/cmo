"""Command line: run episodes into a run directory, and build the results table from it.

    uv run python -m cmo.run play --models anthropic:claude-haiku-5-5 --tasks auth_log --seeds 0-2 --out runs/pilot
    uv run python -m cmo.run report runs/pilot
"""

import argparse
import json
import os
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

from cmo.agent import ProviderError, label, run_episode
from cmo.env import Environment
from cmo.tasks import registry

DEFAULT_ENV_FILE = Path.home() / ".config" / "cmo" / "env"


def load_env_file(path: Path) -> None:
    """Reads KEY=VALUE lines into the environment. Values never get printed."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.removeprefix("export ").partition("=")
            os.environ.setdefault(key.strip(), value.strip().strip("'\""))


def parse_seeds(text: str) -> list[int]:
    if "-" in text:
        first, last = text.split("-")
        return list(range(int(first), int(last) + 1))
    return [int(seed) for seed in text.split(",")]


MAX_CONSECUTIVE_ERRORS = 3


def episode_path(out: Path, model: str, task: str, seed: int) -> Path:
    return out / label(model) / f"{task}-{seed}.jsonl"


def load_episodes(out: Path) -> list[dict]:
    """The last line of each episode log is its summary."""
    return [json.loads(path.read_text().splitlines()[-1]) for path in sorted(out.glob("*/*.jsonl"))]


def play(arguments) -> None:
    load_env_file(Path(arguments.env_file))
    tasks = registry()
    names = list(tasks) if arguments.tasks == "all" else arguments.tasks.split(",")
    out = Path(arguments.out)
    spent = sum(episode["cost"] for episode in load_episodes(out)) if out.exists() else 0.0
    for model in arguments.models.split(","):
        errors_in_a_row = 0
        for name in names:
            for seed in parse_seeds(arguments.seeds):
                path = episode_path(out, model, name, seed)
                if path.exists() or errors_in_a_row >= MAX_CONSECUTIVE_ERRORS:
                    continue
                if spent >= arguments.cap:
                    sys.exit(f"spend cap reached: USD {spent:.2f} of {arguments.cap:.2f}")
                with Environment(tasks[name], max_steps=arguments.max_steps) as environment:
                    started = time.time()
                    try:
                        episode = run_episode(environment, model, seed)
                    except ProviderError as error:
                        errors_in_a_row += 1
                        out.mkdir(parents=True, exist_ok=True)
                        with open(out / "errors.jsonl", "a") as log:
                            log.write(json.dumps({"model": label(model), "task": name, "seed": seed, "error": str(error)}) + "\n")
                        print(f"{label(model)} {name} seed={seed} provider error: {error}", flush=True)
                        if errors_in_a_row >= MAX_CONSECUTIVE_ERRORS:
                            print(f"{label(model)}: {MAX_CONSECUTIVE_ERRORS} errors in a row, model skipped", flush=True)
                        continue
                errors_in_a_row = 0
                spent += episode.cost
                summary = {
                    "type": "summary", "model": label(model), "task": name, "seed": seed, "reward": episode.reward,
                    "cost": episode.cost, "seconds": round(time.time() - started, 1), **episode.info,
                }
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("".join(json.dumps(event) + "\n" for event in [*episode.events, summary]))
                print(f"{label(model)} {name} seed={seed} reward={episode.reward:.2f} end={episode.info.get('end')} "
                      f"steps={episode.info.get('steps')} cost={episode.cost:.3f} total={spent:.2f}", flush=True)


def report(arguments) -> None:
    episodes = load_episodes(Path(arguments.out))
    groups = defaultdict(list)
    for episode in episodes:
        groups[(episode["model"], episode["task"])].append(episode)
    models = sorted({model for model, _ in groups})
    tasks = [name for name in registry() if any(task == name for _, task in groups)]

    def cell(items: list[dict]) -> str:
        solved = sum(item["reward"] == 1.0 for item in items)
        return f"{statistics.mean(item['reward'] for item in items):.2f} ({solved}/{len(items)})"

    lines = ["| Task | " + " | ".join(models) + " |", "|" + " --- |" * (len(models) + 1)]
    for task in tasks:
        lines.append(f"| {task} | " + " | ".join(cell(groups[(m, task)]) if groups[(m, task)] else "-" for m in models) + " |")
    lines.append("| **all tasks** | " + " | ".join(cell([e for e in episodes if e["model"] == m]) for m in models) + " |")
    lines += ["", "| Model | Episodes | Mean reward | Solved | Health gate failed | Mean steps | Ends | Cost USD |", "|" + " --- |" * 8]
    for model in models:
        items = [e for e in episodes if e["model"] == model]
        gate_failed = sum(not all(e.get("health", {}).values()) for e in items)
        ends = defaultdict(int)
        for item in items:
            ends[item.get("end")] += 1
        lines.append(
            f"| {model} | {len(items)} | {statistics.mean(e['reward'] for e in items):.2f} | "
            f"{sum(e['reward'] == 1.0 for e in items)} | {gate_failed} | {statistics.mean(e.get('steps', 0) for e in items):.1f} | "
            f"{', '.join(f'{k}: {v}' for k, v in sorted(ends.items(), key=str))} | {sum(e['cost'] for e in items):.2f} |")
    print("\n".join(lines))


def main() -> None:
    parser = argparse.ArgumentParser(prog="cmo")
    commands = parser.add_subparsers(required=True)
    play_parser = commands.add_parser("play", help="run episodes")
    play_parser.add_argument("--models", required=True, help="comma-separated, for example anthropic:claude-haiku-5-5,openai:gpt-4o")
    play_parser.add_argument("--tasks", default="all")
    play_parser.add_argument("--seeds", default="0-2", help="a range 0-4 or a list 0,3,7")
    play_parser.add_argument("--out", required=True)
    play_parser.add_argument("--cap", type=float, default=50.0, help="stop when the run directory has spent this many USD")
    play_parser.add_argument("--max-steps", type=int, default=30)
    play_parser.add_argument("--env-file", default=str(DEFAULT_ENV_FILE))
    play_parser.set_defaults(handler=play)
    report_parser = commands.add_parser("report", help="print the results table")
    report_parser.add_argument("out")
    report_parser.set_defaults(handler=report)
    arguments = parser.parse_args()
    arguments.handler(arguments)


if __name__ == "__main__":
    main()
