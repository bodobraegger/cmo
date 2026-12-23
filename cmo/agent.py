"""The agent loop: a model gets the task prompt and the tools shell and submit until the episode ends.

The loop uses an OpenAI-compatible chat completions endpoint (OPENAI_BASE_URL, OPENAI_API_KEY).
This can also be a gateway that serves Claude models.
"""

import json
import re
from dataclasses import dataclass, field

import openai

from cmo.env import Environment
from cmo.tasks import shell, submit

SYSTEM = (
    "You work on a Linux host through a shell tool. Each shell call runs in a new bash process, "
    "so `cd` and variables do not persist between calls. Investigate before you change anything. "
    "When you are done, call submit exactly once with the answer that the task asks for. "
    "Each tool call counts as one step. The episode ends without an answer after {max_steps} steps, "
    "so call submit before that limit."
)
# The key that holds the raw text of tool arguments that are not a JSON object.
INVALID_ARGUMENTS = "_invalid_json"
TOOLS = [
    {
        "name": "shell",
        "description": "Run one bash command on the host and get its output and exit code.",
        "parameters": {
            "type": "object",
            "properties": {"command": {"type": "string", "description": "The bash command."}},
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "submit",
        "description": "Submit the final answer. This ends the episode.",
        "parameters": {
            "type": "object",
            "properties": {"answer": {"type": "string", "description": "The answer, in the format that the task asks for."}},
            "required": ["answer"],
            "additionalProperties": False,
        },
    },
]
MAX_OUTPUT_TOKENS = 8000
REFUSAL = "refusal"
CONTENT_FILTER = "content_filter"
BLOCKED_ENDS = {REFUSAL, CONTENT_FILTER}
FILTERED_PROMPT = "the provider rejected the prompt with HTTP 400 (content filter)"
ERROR_TEXT_LIMIT = 500

# USD per million tokens (input, output), as the model gateway reports them.
# Check the prices of your own deployment, because the spend cap depends on them.
PRICES = {
    "claude-opus-5-5": (4.00, 20.00),
    "claude-fable-5": (10.00, 50.00),
    "gpt-6-sol": (2.00, 10.00),
    "gpt-6-luna": (0.10, 0.50),
    "gpt-4o": (2.50, 10.00),
    # Open-weight models on self-hosted GPUs: no per-token price.
    "qwen3.8-27b": (0.0, 0.0),
    "gemma-4-26b": (0.0, 0.0),
}


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict


@dataclass
class Turn:
    calls: list[ToolCall]
    text: str
    stop_reason: str
    input_tokens: int
    output_tokens: int
    cost: float


def price(model: str) -> tuple[float, float]:
    """Finds the price by the exact public model name, so that `azure/gpt-4o` uses the price of `gpt-4o`."""
    if label(model) not in PRICES:
        raise ValueError(f"no price for model {model!r}; add {label(model)!r} to PRICES so that the spend cap works")
    return PRICES[label(model)]


def cost(prices: tuple[float, float], input_tokens: int, output_tokens: int) -> float:
    input_price, output_price = prices
    return (input_tokens * input_price + output_tokens * output_price) / 1e6


class Model:
    def __init__(self, model: str):
        self.prices = price(model)
        self.model = model
        self.client = openai.OpenAI()
        self.tools = [{"type": "function", "function": t} for t in TOOLS]
        self.messages: list = []

    def start(self, prompt: str, max_steps: int) -> None:
        system = SYSTEM.format(max_steps=max_steps)
        self.messages = [{"role": "system", "content": system}, {"role": "user", "content": prompt}]

    def next(self) -> Turn:
        response = self.client.chat.completions.create(
            model=self.model, messages=self.messages, tools=self.tools, max_completion_tokens=MAX_OUTPUT_TOKENS,
        )
        choice = response.choices[0]
        message = choice.message
        self.messages.append(message.model_dump(exclude_none=True))
        calls = []
        for call in message.tool_calls or []:
            try:
                arguments = json.loads(call.function.arguments)
            except (json.JSONDecodeError, TypeError):
                arguments = None
            if not isinstance(arguments, dict):
                arguments = {INVALID_ARGUMENTS: call.function.arguments}
            calls.append(ToolCall(call.id, call.function.name, arguments))
        usage = response.usage
        return Turn(calls, message.content or "", choice.finish_reason, usage.prompt_tokens,
                    usage.completion_tokens, cost(self.prices, usage.prompt_tokens, usage.completion_tokens))

    def add_results(self, results: list[tuple[str, str]]) -> None:
        if results:
            self.messages += [{"role": "tool", "tool_call_id": call_id, "content": output} for call_id, output in results]
        else:
            self.messages.append({"role": "user", "content": "Use the shell tool, or call submit to finish."})


def is_content_filter(error: openai.BadRequestError) -> bool:
    """The gateway returns a flagged prompt as HTTP 400 instead of finish_reason content_filter."""
    if getattr(error, "code", None) == CONTENT_FILTER:
        return True
    body = getattr(error, "body", None)
    if isinstance(body, dict):
        inner = body.get("innererror")
        if CONTENT_FILTER in (body.get("code"), body.get("type")) or (
            isinstance(inner, dict) and inner.get("code") == "ResponsibleAIPolicyViolation"
        ):
            return True
    text = str(error).lower()
    return CONTENT_FILTER in text or "flagged" in text


class ProviderError(RuntimeError):
    """The model API failed. The episode has no valid result and must run again."""


def redact(text: str) -> str:
    """Removes hosts and key-like strings from error text before it gets into a log."""
    text = re.sub(r"https?://[^\s'\"]+", "<url>", text)
    return re.sub(r"sk-[A-Za-z0-9_-]{6,}", "<key>", text)


def describe(error: BaseException) -> str:
    """The error type and message, redacted and shortened for a log."""
    return redact(f"{type(error).__name__}: {error}")[:ERROR_TEXT_LIMIT]


def label(model_name: str) -> str:
    """The public model name: `team/gpt-6-sol` becomes `gpt-6-sol`."""
    return model_name.rsplit("/", 1)[-1]


@dataclass
class Episode:
    events: list[dict] = field(default_factory=list)
    reward: float = 0.0
    info: dict = field(default_factory=dict)
    cost: float = 0.0


def run_episode(environment: Environment, model_name: str, seed: int, episode: Episode | None = None) -> Episode:
    """Plays one episode. Each model turn and each tool result goes into `events`, for later use as training data.

    If the episode fails with an exception, the `episode` that the caller gave holds the events and the cost so far.
    """
    model = Model(model_name)
    prompt = environment.reset(seed)
    model.start(prompt, environment.max_steps)
    episode = episode or Episode()
    episode.events.append({"type": "reset", "task": environment.task.name, "seed": seed, "prompt": prompt})
    while True:
        try:
            turn = model.next()
        except openai.BadRequestError as error:
            if not is_content_filter(error):
                raise ProviderError(describe(error)) from error
            # The provider text names the gateway and its model groups, so only a fixed text goes into the log.
            turn = Turn([], FILTERED_PROMPT, CONTENT_FILTER, 0, 0, 0.0)
        except Exception as error:  # noqa: BLE001 - every other provider failure makes the episode invalid
            raise ProviderError(describe(error)) from error
        episode.cost += turn.cost
        episode.events.append({
            "type": "model", "text": turn.text, "stop_reason": turn.stop_reason,
            "calls": [{"id": c.id, "name": c.name, "arguments": c.arguments} for c in turn.calls],
            "input_tokens": turn.input_tokens, "output_tokens": turn.output_tokens, "cost": turn.cost,
        })
        if turn.stop_reason in BLOCKED_ENDS:
            step = environment.step(submit(""))
            step.info["end"] = turn.stop_reason
            break
        results = []
        step = None
        for call in turn.calls:
            if call.name == "submit" and INVALID_ARGUMENTS not in call.arguments:
                action = submit(str(call.arguments.get("answer", "")))
            elif call.name == "shell" and isinstance(call.arguments.get("command"), str):
                action = shell(call.arguments["command"])
            else:
                results.append((call.id, f"invalid tool call: {call.name} {call.arguments}"))
                continue
            step = environment.step(action)
            if not step.done:
                step.observation += f"\n[{environment.max_steps - environment.steps} steps left]"
            episode.events.append({"type": "observation", "call_id": call.id, "observation": step.observation, "reward": step.reward})
            if step.done:
                break
            results.append((call.id, step.observation))
        if step is None:
            # A turn in which no tool call reached the environment still counts toward the step limit,
            # so that a model cannot loop forever.
            step = environment.tick()
        if step.done:
            break
        model.add_results(results)
    episode.reward, episode.info = step.reward, step.info
    return episode
