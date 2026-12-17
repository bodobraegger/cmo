"""The RL interface: reset(seed) returns the prompt, step(action) returns a Step (observation, reward, done, info)."""

from dataclasses import dataclass

from cmo.sandbox import Sandbox, SandboxError
from cmo.tasks import Action, Scenario, Task

MAX_STEPS = 30
STEP_LIMIT = "step limit"
SUBMITTED = "submitted"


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

    def __init__(self, task: Task, max_steps: int | None = None):
        """Without `max_steps`, the limit is the `max_steps` attribute of the task, or MAX_STEPS."""
        self.task = task
        self.max_steps = max_steps or getattr(task, "max_steps", MAX_STEPS)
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
        self._count_step()
        if action["tool"] == "submit":
            return self._finish(action["answer"], SUBMITTED)
        if action["tool"] != "shell":
            raise ValueError(f"unknown tool {action['tool']!r}")
        return self._continue(self.sandbox.execute(action["command"], user=self.task.agent_user))

    def tick(self) -> Step:
        """Counts a model turn in which no tool call reached the environment. No command runs in the container."""
        self._count_step()
        return self._continue("")

    def _count_step(self) -> None:
        if self.sandbox is None:
            raise RuntimeError("call reset() before step()")
        self.steps += 1

    def _continue(self, observation: str) -> Step:
        if self.steps >= self.max_steps:
            return self._finish(None, STEP_LIMIT, observation)
        return Step(observation, 0.0, False, {})

    def _finish(self, answer: str | None, reason: str, observation: str = "") -> Step:
        info = {"end": reason, "answer": answer, "steps": self.steps}
        error = None
        try:
            if self.sandbox.running():
                checkpoints = self.task.checkpoints(self.sandbox, self.scenario, answer)
                health = self.task.health(self.sandbox, self.scenario)
            else:
                error = "the container stopped"
        except SandboxError as exception:
            error = str(exception)
        if error is not None:
            # The agent can stop its own container. The verifier then cannot read the state, so the reward is 0.
            checkpoints, health = {"verifiable": False}, {"sandbox": False}
            info["error"] = error
        info |= {"checkpoints": checkpoints, "health": health}
        return Step(observation or f"episode over: {reason}", score(checkpoints, health), True, info)

    def close(self) -> None:
        if self.sandbox is not None:
            self.sandbox.close()
            self.sandbox = None

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()


def play(environment: Environment, seed: int, actions: list[Action]) -> Step:
    """Resets the environment with `seed` and takes the scripted actions until the episode ends."""
    environment.reset(seed)
    for action in actions:
        step = environment.step(action)
        if step.done:
            return step
    raise ValueError(f"{environment.task.name}: the actions ended before the episode")
