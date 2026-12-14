"""The RL interface: reset(seed) returns the prompt, step(action) returns a Step (observation, reward, done, info)."""

from dataclasses import dataclass

from cmo.sandbox import Sandbox, SandboxError
from cmo.tasks import Action, Scenario, Task

MAX_STEPS = 30


def score(checkpoints: dict[str, bool], health: dict[str, bool]) -> float:
    """Fraction of checkpoints passed, multiplied by a gate that needs every health check to pass."""
    if not all(health.values()):
        return 0.0
    return sum(checkpoints.values()) / len(checkpoints)


@dataclass
class Step:
    observation: str
    reward: float
    done: bool
    info: dict


class Environment:
    """One task in one container. The reward is sparse: 0 until the episode ends, then the score."""

    def __init__(self, task: Task, max_steps: int = MAX_STEPS):
        self.task = task
        self.max_steps = max_steps
        self.sandbox: Sandbox | None = None
        self.scenario: Scenario | None = None
        self.steps = 0

    def reset(self, seed: int) -> str:
        self.close()
        self.scenario = self.task.generate(seed)
        self.sandbox = Sandbox(capabilities=self.task.capabilities)
        self.sandbox.start()
        self.sandbox.setup(self.scenario.setup)
        for user, command in self.scenario.daemons:
            self.sandbox.spawn(command, user)
        self.task.observe(self.sandbox, self.scenario)
        self.steps = 0
        return self.task.prompt

    def step(self, action: Action) -> Step:
        if self.sandbox is None:
            raise RuntimeError("call reset() before step()")
        self.steps += 1
        if action["tool"] == "submit":
            return self._finish(action["answer"], "submitted")
        if action["tool"] != "shell":
            raise ValueError(f"unknown tool {action['tool']!r}")
        observation = self.sandbox.execute(action["command"], user=self.task.agent_user)
        if self.steps >= self.max_steps:
            return self._finish(None, "step limit", observation)
        return Step(observation, 0.0, False, {})

    def _finish(self, answer: str | None, reason: str, observation: str = "") -> Step:
        try:
            checkpoints = self.task.checkpoints(self.sandbox, self.scenario, answer)
            health = self.task.health(self.sandbox, self.scenario)
        except SandboxError as error:
            # The agent can stop its own container. The verifier then cannot read the state, so the reward is 0.
            checkpoints, health = {"verifiable": False}, {"sandbox": False}
            reason = f"{reason}; sandbox error: {error}"
        reward = score(checkpoints, health)
        info = {"end": reason, "answer": answer, "checkpoints": checkpoints, "health": health, "steps": self.steps}
        return Step(observation or f"episode over: {reason}", reward, True, info)

    def close(self) -> None:
        if self.sandbox is not None:
            self.sandbox.close()
            self.sandbox = None

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
