"""An adapter with the API of Gymnasium (https://gymnasium.farama.org/api/env/) around Environment.

CMO does not depend on gymnasium. CmoEnv has the same methods and return values as `gymnasium.Env`,
so a project that has gymnasium can subclass both (`class Env(CmoEnv, gymnasium.Env)`), but it does
not have to. There are no `action_space` and `observation_space`, because both are text.

    uv run python -m cmo.gym    # plays one oracle episode of auth_log
"""

from cmo.env import MAX_STEPS, STEP_LIMIT, SUBMITTED, Environment
from cmo.tasks import Action, Task, registry


class CmoEnv:
    """One task. The observation is text: the task prompt after reset, the command output after each step.

    The action is a dict: {"tool": "shell", "command": str} or {"tool": "submit", "answer": str}.
    `terminated` is True after a submit action, `truncated` is True at the step limit.
    """

    metadata = {"render_modes": []}

    def __init__(self, task: str | Task, max_steps: int = MAX_STEPS):
        self.environment = Environment(registry()[task] if isinstance(task, str) else task, max_steps=max_steps)
        self.seed: int | None = None

    def reset(self, seed: int | None = None, options: dict | None = None) -> tuple[str, dict]:
        """Starts a new container. Without `seed`, the seed is the last seed plus 1, or 0 at the first reset.

        The scenario depends only on the seed. `options` has no effect.
        """
        self.seed = seed if seed is not None else (0 if self.seed is None else self.seed + 1)
        prompt = self.environment.reset(self.seed)
        return prompt, {"task": self.environment.task.name, "seed": self.seed}

    def step(self, action: Action) -> tuple[str, float, bool, bool, dict]:
        result = self.environment.step(action)
        end = result.info.get("end")
        return result.observation, result.reward, end == SUBMITTED, end == STEP_LIMIT, result.info

    def close(self) -> None:
        self.environment.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()


if __name__ == "__main__":
    with CmoEnv("auth_log") as env:
        observation, info = env.reset(seed=0)
        assert info == {"task": "auth_log", "seed": 0}, info
        task = env.environment.task
        for action in task.oracle(env.environment.scenario):
            observation, reward, terminated, truncated, info = env.step(action)
            if terminated or truncated:
                break
        print(f"reward={reward} terminated={terminated} truncated={truncated} checkpoints={info['checkpoints']}")
        assert (reward, terminated, truncated) == (1.0, True, False)
