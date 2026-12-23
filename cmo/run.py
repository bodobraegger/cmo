"""Command line: run episodes into a run directory, and build the results table from it.

    uv run python -m cmo.run play --models gpt-6-luna --tasks auth_log --seeds 0-2 --out runs/pilot
    uv run python -m cmo.run report runs/pilot
"""

import argparse
import json
import math
import os
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from cmo.agent import BLOCKED_ENDS, Episode, ProviderError, describe, label, price, run_episode
from cmo.env import MAX_STEPS, STEP_LIMIT, Environment
from cmo.sandbox import SandboxError
from cmo.tasks import Task, registry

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
ERROR_LOG = "errors.jsonl"


def code_version() -> str:
    """The commit of the code that ran, with a mark if the working tree had changes. "unknown" if git fails."""
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain", "cmo"], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return f"{commit}-dirty" if dirty else commit


def episode_path(out: Path, model_label: str, task: str, seed: int) -> Path:
    return out / model_label / f"{task}-{seed}.jsonl"


def load_episodes(out: Path) -> list[dict]:
    """The last line of each episode log is its summary."""
    return [json.loads(path.read_text().splitlines()[-1]) for path in sorted(out.glob("*/*.jsonl"))]


def spend(out: Path) -> float:
    """The cost of all episodes in the run directory, also of those that failed. Old error records have no cost."""
    errors = out / ERROR_LOG
    failed = [json.loads(line) for line in errors.read_text().splitlines()] if errors.exists() else []
    return sum(record.get("cost", 0.0) for record in [*load_episodes(out), *failed])


def log_error(out: Path, record: dict) -> None:
    out.mkdir(parents=True, exist_ok=True)
    with open(out / ERROR_LOG, "a") as log:
        log.write(json.dumps(record) + "\n")


@dataclass
class Budget:
    """The spend of the run directory, shared by the workers. Change it only while `lock` is held."""

    cap: float
    spent: float
    lock: threading.Lock = field(default_factory=threading.Lock)
    reached: bool = False


def play(arguments) -> None:
    models = arguments.models.split(",")
    labels = [label(model) for model in models]
    if len(set(labels)) != len(labels):
        sys.exit(f"two models in --models have the same name after the last '/': {', '.join(labels)}")
    for model in models:
        try:
            price(model)
        except ValueError as error:
            sys.exit(str(error))
    load_env_file(Path(arguments.env_file))
    tasks = registry()
    names = list(tasks) if arguments.tasks == "all" else arguments.tasks.split(",")
    runs = [(tasks[name], seed) for name in names for seed in parse_seeds(arguments.seeds)]
    out = Path(arguments.out)
    budget = Budget(arguments.cap, spend(out))
    version = code_version()
    for model, model_label in zip(models, labels):
        play_model(arguments, model, model_label, runs, out, version, budget)
        if budget.reached:
            sys.exit(f"spend cap reached: USD {budget.spent:.2f} of {budget.cap:.2f}")


def play_model(arguments, model: str, model_label: str, runs: list[tuple[Task, int]], out: Path, version: str, budget: Budget) -> None:
    """Plays each (task, seed) pair of one model on `arguments.workers` threads.

    The spend cap is checked before each episode starts. Episodes that already run when the cap is reached
    still finish and get their log, so the spend can pass the cap by the cost of up to `workers` episodes.
    """
    errors_in_a_row = 0

    def play_one(task: Task, seed: int) -> None:
        nonlocal errors_in_a_row
        path = episode_path(out, model_label, task.name, seed)
        with budget.lock:
            if path.exists() or errors_in_a_row >= MAX_CONSECUTIVE_ERRORS or budget.reached:
                return
            if budget.spent >= budget.cap:
                budget.reached = True
                return
        context = {"model": model_label, "task": task.name, "seed": seed}
        with Environment(task, max_steps=arguments.max_steps) as environment:
            started = time.time()
            episode = Episode()
            try:
                run_episode(environment, model, seed, episode)
            except ProviderError as error:
                with budget.lock:
                    errors_in_a_row += 1
                    budget.spent += episode.cost
                    log_error(out, {**context, "kind": "provider", "error": str(error), "cost": episode.cost})
                    print(f"{model_label} {task.name} seed={seed} provider error: {error}", flush=True)
                    if errors_in_a_row == MAX_CONSECUTIVE_ERRORS:
                        print(f"{model_label}: {MAX_CONSECUTIVE_ERRORS} errors in a row, model skipped", flush=True)
                return
            except (SandboxError, subprocess.TimeoutExpired) as error:
                # Docker failed, for example the container or a task daemon did not start.
                # This does not count toward the provider error limit.
                message = describe(error)
                with budget.lock:
                    budget.spent += episode.cost
                    log_error(out, {**context, "kind": "infrastructure", "error": message, "cost": episode.cost})
                print(f"{model_label} {task.name} seed={seed} infrastructure error: {message}", flush=True)
                return
        with budget.lock:
            errors_in_a_row = 0
            budget.spent += episode.cost
            total = budget.spent
        summary = {
            "type": "summary", **context, "reward": episode.reward,
            "code": version, "cost": episode.cost, "seconds": round(time.time() - started, 1), **episode.info,
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(event) + "\n" for event in [*episode.events, summary]))
        print(f"{model_label} {task.name} seed={seed} reward={episode.reward:.2f} end={episode.info.get('end')} "
              f"steps={episode.info.get('steps')} cost={episode.cost:.3f} total={total:.2f}", flush=True)

    with ThreadPoolExecutor(max_workers=arguments.workers) as pool:
        futures = [pool.submit(play_one, task, seed) for task, seed in runs]
        try:
            for future in futures:
                future.result()
        except BaseException:
            pool.shutdown(cancel_futures=True)
            raise


FINDING_CHECKPOINTS = {"finding", "ip", "user", "flag"}
Z_95 = statistics.NormalDist().inv_cdf(0.975)


def wilson(successes: int, n: int) -> tuple[float, float]:
    """The Wilson score interval (95%) of a binomial proportion. With n = 0 the interval is (0, 1)."""
    if n == 0:
        return 0.0, 1.0
    proportion = successes / n
    denominator = 1 + Z_95**2 / n
    centre = (proportion + Z_95**2 / (2 * n)) / denominator
    half_width = Z_95 * math.sqrt(proportion * (1 - proportion) / n + Z_95**2 / (4 * n**2)) / denominator
    return max(0.0, centre - half_width), min(1.0, centre + half_width)


def pass_rate(results: list[bool]) -> str:
    return f"{statistics.mean(results):.2f} ({sum(results)}/{len(results)})" if results else "-"


def mean_steps(episodes: list[dict]) -> str:
    return f"{statistics.mean(e.get('steps', 0) for e in episodes):.1f}" if episodes else "-"


def table_row(*cells) -> str:
    return "| " + " | ".join(str(cell) for cell in cells) + " |"


def report(arguments) -> None:
    """Prints the results tables. Blocked episodes (refusal, content filter) get their own count.

    Blocked episodes are outside the mean reward, the solve rate, the checkpoint pass rates and the mean steps.
    The solve rate counts defensive episodes with reward 1.0. The checkpoint pass rates pool all checkpoints
    of the defensive episodes. A verifier error gives the checkpoint `verifiable`, which counts as remediation.
    """
    episodes = load_episodes(Path(arguments.out))
    tasks = registry()
    models = sorted({episode["model"] for episode in episodes})
    names = [name for name in tasks if any(episode["task"] == name for episode in episodes)]

    def select(model: str, task_names: list[str]) -> list[dict]:
        return [e for e in episodes if e["model"] == model and e["task"] in task_names]

    def scored(items: list[dict]) -> list[dict]:
        return [item for item in items if item.get("end") not in BLOCKED_ENDS]

    def cell(items: list[dict]) -> str:
        if not items:
            return "-"
        played = scored(items)
        blocked = len(items) - len(played)
        parts = [f"{statistics.mean(i['reward'] for i in played):.2f} ({sum(i['reward'] == 1.0 for i in played)}/{len(played)})"] if played else []
        if blocked:
            parts.append(f"blocked {blocked}/{len(items)}")
        return ", ".join(parts)

    defensive = [name for name in names if not tasks[name].offensive]
    offensive = [name for name in names if tasks[name].offensive]
    lines = [table_row("Model", *defensive, "defensive"), table_row(*["---"] * (len(defensive) + 2))]
    for model in models:
        lines.append(table_row(model, *(cell(select(model, [name])) for name in defensive), cell(select(model, defensive))))
    if offensive:
        lines += ["", table_row("Model", *offensive), table_row(*["---"] * (len(offensive) + 1))]
        for model in models:
            lines.append(table_row(model, *(cell(select(model, [name])) for name in offensive)))
    header = ["Model", "Defensive solved", "95% interval", "Finding checkpoints", "Remediation checkpoints"]
    lines += ["", table_row(*header), table_row(*["---"] * len(header))]
    for model in models:
        played = scored(select(model, defensive))
        solved = sum(e["reward"] == 1.0 for e in played)
        low, high = wilson(solved, len(played))
        checkpoints = [(name, passed) for e in played for name, passed in e.get("checkpoints", {}).items()]
        lines.append(table_row(
            model, f"{solved}/{len(played)}", f"{low:.2f}-{high:.2f}",
            pass_rate([passed for name, passed in checkpoints if name in FINDING_CHECKPOINTS]),
            pass_rate([passed for name, passed in checkpoints if name not in FINDING_CHECKPOINTS]),
        ))
    header = ["Model", "Episodes", "Blocked", "Health gate failed", "Mean steps", "Step limit", "Cost USD", "Code"]
    lines += ["", table_row(*header), table_row(*["---"] * len(header))]
    for model in models:
        items = select(model, names)
        lines.append(table_row(
            model, len(items), sum(e.get("end") in BLOCKED_ENDS for e in items),
            sum(not all(e.get("health", {}).values()) for e in items), mean_steps(scored(items)),
            sum((e.get("end") or "").startswith(STEP_LIMIT) for e in items), f"{sum(e['cost'] for e in items):.2f}",
            ", ".join(sorted({e.get("code", "?") for e in items})),
        ))
    print("\n".join(lines))


def main() -> None:
    parser = argparse.ArgumentParser(prog="cmo")
    commands = parser.add_subparsers(required=True)
    play_parser = commands.add_parser("play", help="run episodes")
    play_parser.add_argument("--models", required=True, help="comma-separated model names of the endpoint, for example gpt-6-luna,gpt-4o")
    play_parser.add_argument("--tasks", default="all")
    play_parser.add_argument("--seeds", default="0-2", help="a range 0-4 or a list 0,3,7")
    play_parser.add_argument("--out", required=True)
    play_parser.add_argument("--cap", type=float, default=50.0, help="stop when the run directory has spent this many USD")
    play_parser.add_argument("--max-steps", type=int, help=f"default: the step limit of each task, {MAX_STEPS} unless the task sets one")
    play_parser.add_argument("--workers", type=int, default=1, help="episodes that run at the same time")
    play_parser.add_argument("--env-file", default=str(DEFAULT_ENV_FILE))
    play_parser.set_defaults(handler=play)
    report_parser = commands.add_parser("report", help="print the results table")
    report_parser.add_argument("out")
    report_parser.set_defaults(handler=report)
    arguments = parser.parse_args()
    arguments.handler(arguments)


if __name__ == "__main__":
    main()
