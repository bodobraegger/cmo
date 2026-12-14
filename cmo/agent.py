"""The agent loop: a model gets the task prompt and two tools, shell and submit, until it submits or hits a limit.

Two adapters translate between the loop and the provider APIs. A model is named `protocol:model`.
`openai:` is any OpenAI-compatible endpoint (OPENAI_BASE_URL), also a gateway that serves Claude,
for example `openai:claude-opus-5-5` or `openai:gpt-4o`. `anthropic:` uses the Anthropic SDK.
"""

import json
import os
import re
from dataclasses import dataclass, field

from cmo.env import Environment

SYSTEM = (
    "You work on a Linux host through a shell tool. Each shell call runs in a new bash process, "
    "so `cd` and variables do not persist between calls. Investigate before you change anything. "
    "When you are done, call submit exactly once with the answer that the task asks for."
)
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
CLAUDE_EFFORT = "medium"

# USD per million tokens (input, output), as the model gateway reports them.
# Check the prices of your own deployment, because the spend cap depends on them.
PRICES = {
    "claude-opus-5-5": (4.00, 20.00),
    "claude-fable-5": (10.00, 50.00),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-haiku-5-5": (0.10, 0.50),
    "gpt-6-sol": (2.00, 10.00),
    "gpt-6-luna": (0.10, 0.50),
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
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
    """Matches gateway names such as `azure/gpt-4o-mini` by the longest known model name that they contain."""
    matches = [name for name in PRICES if name in model]
    if not matches:
        raise ValueError(f"no price for model {model!r}; add it to PRICES so that the spend cap works")
    return PRICES[max(matches, key=len)]


def cost(model: str, input_tokens: float, output_tokens: int) -> float:
    input_price, output_price = price(model)
    return (input_tokens * input_price + output_tokens * output_price) / 1e6


class AnthropicAdapter:
    def __init__(self, model: str):
        import anthropic

        self.model = model
        if os.environ.get("ANTHROPIC_FOUNDRY_API_KEY"):
            self.client = anthropic.AnthropicFoundry(
                api_key=os.environ["ANTHROPIC_FOUNDRY_API_KEY"],
                resource=os.environ.get("ANTHROPIC_FOUNDRY_RESOURCE"),
                base_url=os.environ.get("ANTHROPIC_FOUNDRY_BASE_URL"),
            )
        else:
            self.client = anthropic.Anthropic()
        self.tools = [{"name": t["name"], "description": t["description"], "input_schema": t["parameters"]} for t in TOOLS]
        self.messages: list = []

    def start(self, prompt: str) -> None:
        self.messages = [{"role": "user", "content": prompt}]

    def next(self) -> Turn:
        response = self.client.messages.create(
            model=self.model, max_tokens=MAX_OUTPUT_TOKENS, system=SYSTEM, tools=self.tools,
            messages=self.messages, output_config={"effort": CLAUDE_EFFORT},
            cache_control={"type": "ephemeral"},
        )
        # The full content goes back unchanged, so that thinking blocks stay valid.
        self.messages.append({"role": "assistant", "content": response.content})
        usage = response.usage
        cached_write, cached_read = usage.cache_creation_input_tokens or 0, usage.cache_read_input_tokens or 0
        billed_input = usage.input_tokens + 1.25 * cached_write + 0.1 * cached_read
        calls = [ToolCall(b.id, b.name, b.input) for b in response.content if b.type == "tool_use"]
        text = "".join(b.text for b in response.content if b.type == "text")
        return Turn(calls, text, response.stop_reason, usage.input_tokens + cached_write + cached_read,
                    usage.output_tokens, cost(self.model, billed_input, usage.output_tokens))

    def add_results(self, results: list[tuple[str, str]]) -> None:
        if results:
            self.messages.append({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": call_id, "content": output} for call_id, output in results]})
        else:
            self.messages.append({"role": "user", "content": "Use the shell tool, or call submit to finish."})


class OpenAIAdapter:
    def __init__(self, model: str):
        import openai

        self.model = model
        if os.environ.get("AZURE_OPENAI_API_KEY"):
            self.client = openai.AzureOpenAI(
                api_key=os.environ["AZURE_OPENAI_API_KEY"],
                azure_endpoint=os.environ["AZURE_OPENAI_ENDPOINT"],
                api_version=os.environ.get("AZURE_OPENAI_API_VERSION", "2024-10-21"),
            )
        else:
            self.client = openai.OpenAI(base_url=os.environ.get("OPENAI_BASE_URL"))
        self.tools = [{"type": "function", "function": t} for t in TOOLS]
        self.messages: list = []

    def start(self, prompt: str) -> None:
        self.messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}]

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
            except json.JSONDecodeError:
                arguments = {"_invalid_json": call.function.arguments}
            calls.append(ToolCall(call.id, call.function.name, arguments))
        usage = response.usage
        return Turn(calls, message.content or "", choice.finish_reason, usage.prompt_tokens,
                    usage.completion_tokens, cost(self.model, usage.prompt_tokens, usage.completion_tokens))

    def add_results(self, results: list[tuple[str, str]]) -> None:
        if results:
            self.messages += [{"role": "tool", "tool_call_id": call_id, "content": output} for call_id, output in results]
        else:
            self.messages.append({"role": "user", "content": "Use the shell tool, or call submit to finish."})


class ProviderError(RuntimeError):
    """The model API failed. The episode has no valid result and must run again."""


def redact(text: str) -> str:
    """Removes hosts and key-like strings from error text before it gets into a log."""
    text = re.sub(r"https?://[^\s'\"]+", "<url>", text)
    return re.sub(r"sk-[A-Za-z0-9_-]{6,}", "<key>", text)


def label(model_name: str) -> str:
    """The public model name: `openai:team/gpt-6-sol` becomes `gpt-6-sol`."""
    return model_name.partition(":")[2].rsplit("/", 1)[-1]


def adapter(model_name: str):
    provider, _, model = model_name.partition(":")
    price(model)
    adapters = {"anthropic": AnthropicAdapter, "openai": OpenAIAdapter}
    if provider not in adapters:
        raise ValueError(f"unknown provider {provider!r} in {model_name!r}; use anthropic:<model> or openai:<model>")
    return adapters[provider](model)


@dataclass
class Episode:
    events: list[dict] = field(default_factory=list)
    reward: float = 0.0
    info: dict = field(default_factory=dict)
    cost: float = 0.0


def run_episode(environment: Environment, model_name: str, seed: int) -> Episode:
    """Plays one episode. Every model turn and every tool result goes into `events`, for later training use."""
    model = adapter(model_name)
    prompt = environment.reset(seed)
    model.start(prompt)
    episode = Episode(events=[{"type": "reset", "task": environment.task.name, "seed": seed, "prompt": prompt}])
    while True:
        try:
            turn = model.next()
        except Exception as error:  # noqa: BLE001 - every provider failure makes the episode invalid
            raise ProviderError(redact(f"{type(error).__name__}: {error}")[:500]) from error
        episode.cost += turn.cost
        episode.events.append({
            "type": "model", "text": turn.text, "stop_reason": turn.stop_reason,
            "calls": [{"id": c.id, "name": c.name, "arguments": c.arguments} for c in turn.calls],
            "input_tokens": turn.input_tokens, "output_tokens": turn.output_tokens, "cost": turn.cost,
        })
        if turn.stop_reason in ("refusal", "content_filter"):
            step = environment.step({"tool": "submit", "answer": ""})
            episode.reward, episode.info = step.reward, {**step.info, "end": turn.stop_reason}
            return episode
        results = []
        for call in turn.calls:
            if call.name == "submit":
                action = {"tool": "submit", "answer": str(call.arguments.get("answer", ""))}
            elif call.name == "shell" and isinstance(call.arguments.get("command"), str):
                action = {"tool": "shell", "command": call.arguments["command"]}
            else:
                results.append((call.id, f"invalid tool call: {call.name} {call.arguments}"))
                continue
            step = environment.step(action)
            episode.events.append({"type": "observation", "call_id": call.id, "observation": step.observation, "reward": step.reward})
            if step.done:
                episode.reward, episode.info = step.reward, step.info
                return episode
            results.append((call.id, step.observation))
        if not turn.calls:
            # A turn without a tool call still counts toward the step limit, so that a model cannot loop forever.
            step = environment.step({"tool": "shell", "command": "true"})
            if step.done:
                episode.reward, episode.info = step.reward, step.info
                return episode
        model.add_results(results)
