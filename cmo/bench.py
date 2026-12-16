"""Throughput of the environment without a model: plays the scripted oracle of each task on parallel workers.

    uv run python -m cmo.bench --workers 4 --episodes 8
"""

import argparse
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from cmo.env import Environment, play
from cmo.tasks import Task, registry


def oracle_reward(task: Task, seed: int) -> float:
    with Environment(task) as environment:
        return play(environment, seed, task.oracle(task.generate(seed))).reward


def main() -> None:
    parser = argparse.ArgumentParser(prog="cmo.bench")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--episodes", type=int, default=8, help="episodes in total, in turn over the tasks")
    parser.add_argument("--tasks", default="all")
    arguments = parser.parse_args()
    tasks = registry()
    names = list(tasks) if arguments.tasks == "all" else arguments.tasks.split(",")
    runs = [(tasks[names[index % len(names)]], index // len(names)) for index in range(arguments.episodes)]
    started = time.time()
    with ThreadPoolExecutor(max_workers=arguments.workers) as pool:
        rewards = list(pool.map(lambda run: oracle_reward(*run), runs))
    seconds = time.time() - started
    for (task, seed), reward in zip(runs, rewards):
        if reward != 1.0:
            print(f"{task.name} seed={seed}: oracle reward {reward:.2f}")
    print(f"{len(runs)} episodes, {arguments.workers} workers, {seconds:.1f} s, "
          f"{len(runs) / seconds * 60:.1f} episodes per minute, all oracle rewards 1.0: {all(r == 1.0 for r in rewards)}")
    if not all(reward == 1.0 for reward in rewards):
        sys.exit(1)


if __name__ == "__main__":
    main()
