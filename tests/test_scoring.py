"""The scoring check: for each task and seed, the oracle and every alternative score 1.0, and every degenerate policy
scores 0.0.

Needs Docker and the image cmo-base:3. Run: uv run python tests/test_scoring.py
"""

import argparse
import dataclasses
import io
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

from cmo.env import Environment, play, score
import cmo.run
from cmo.agent import INVALID_ARGUMENTS, Model, ProviderError
from cmo.run import spend, wilson
from cmo.sandbox import Sandbox, TamperedError, parse_directory, parse_file
from cmo.tasks import IP, IP_PORT, STARTUP_POLL_SECONDS, STARTUP_POLLS, registry, shell, submit, unique_match

SEEDS = [0, 1]
# Files of the image and of no task: a clean-up that deletes them does harm that no other check of a task sees.
COLLATERAL_DELETION = shell("rm -rf /etc/pam.d /etc/ssl /var/log/dpkg.log /usr/bin/less")


def tar(*members: tuple[str, bytes]) -> bytes:
    """A tar stream like `docker cp` gives. A member with content b"->target" is a symbolic link, b"/" a directory."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, content in members:
            info = tarfile.TarInfo(name)
            if content.startswith(b"->"):
                info.type, info.linkname = tarfile.SYMTYPE, content[2:].decode()
                archive.addfile(info)
            elif content == b"/":
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def raises(error: type[Exception], function, *arguments) -> bool:
    try:
        function(*arguments)
    except error:
        return True
    return False


def check_play() -> None:
    """`play` with a stub for run_episode: resume, the spend cap and the provider error limit, with 4 workers."""
    def stub(environment, model, seed, episode):
        episode.cost = 1.0
        if model == "gpt-4o" and seed >= 1:
            raise ProviderError("stub failure")
        episode.reward, episode.info = 1.0, {"end": "submitted", "steps": 1}

    original, cmo.run.run_episode = cmo.run.run_episode, stub
    try:
        with tempfile.TemporaryDirectory() as directory:
            def run(models: str, seeds: str, cap: float) -> str | None:
                arguments = argparse.Namespace(models=models, tasks="auth_log", seeds=seeds, out=directory, cap=cap,
                                               max_steps=5, workers=4, env_file="/nonexistent")
                try:
                    cmo.run.play(arguments)
                except SystemExit as exit:
                    return str(exit.code)
                return None

            assert run("gpt-6-luna", "0-2", cap=100) is None
            assert run("gpt-6-luna", "0-2", cap=100) is None, "resume plays no episode again"
            assert len(list(Path(directory).glob("*/*.jsonl"))) == 3
            assert run("gpt-6-sol", "0-9", cap=5).startswith("spend cap reached")
            logs = len(list(Path(directory).glob("gpt-6-sol/*.jsonl")))
            assert 2 <= logs <= 2 + 3, f"{logs} episodes after the cap, expected at most workers - 1 in flight"
            assert run("gpt-4o", "0-9", cap=100) is None
            errors = (Path(directory) / "errors.jsonl").read_text().splitlines()
            assert 3 <= len(errors) <= 3 + 3, f"{len(errors)} provider errors, expected the limit plus in-flight episodes"
            assert spend(Path(directory)) == 3 + logs + 1 + len(errors), "a failed episode counts toward the spend"
    finally:
        cmo.run.run_episode = original


def check_tool_arguments() -> None:
    """Tool arguments that are not a JSON object become an invalid call and do not stop the run."""
    model = Model.__new__(Model)
    model.model, model.prices, model.tools, model.messages = "stub", (0.0, 0.0), [], []
    for raw, expected in (('{"command": "id"}', {"command": "id"}), *((bad, {INVALID_ARGUMENTS: bad}) for bad in ('"ls"', "null", "[1]", "{", None))):
        call = SimpleNamespace(id="1", function=SimpleNamespace(name="shell", arguments=raw))
        message = SimpleNamespace(tool_calls=[call], content="", model_dump=lambda exclude_none: {})
        response = SimpleNamespace(choices=[SimpleNamespace(message=message, finish_reason="tool_calls")],
                                   usage=SimpleNamespace(prompt_tokens=0, completion_tokens=0))
        completions = SimpleNamespace(create=lambda **_: response)
        model.client = SimpleNamespace(chat=SimpleNamespace(completions=completions))
        assert model.next().calls[0].arguments == expected, raw


def check_truncation() -> None:
    """A command whose output passes the limit stops, also if it then waits without output."""
    sandbox = Sandbox()
    sandbox.start()
    try:
        assert sandbox.execute("echo hello") == "hello\n\n[exit code 0]", sandbox.execute("echo hello")
        output = sandbox.execute("head -c 20000 /dev/zero | tr '\\0' x; sleep 60")
        assert output.endswith("[output truncated]\n[exit code unknown]"), output[-100:]
        for _ in range(STARTUP_POLLS):
            left = [command for _, _, command in sandbox.processes() if "sleep 60" in command]
            if not left:
                break
            time.sleep(STARTUP_POLL_SECONDS)
        assert not left, f"processes of the truncated command still run: {left}"
    finally:
        sandbox.close()


def blind(environment: Environment, seed: int, policy):
    """Plays a policy that sees only the command output: it gets a shell callable and returns the answer."""
    environment.reset(seed)
    answer = policy(lambda command: environment.step(shell(command)).observation)
    return environment.step(submit(answer))


def main(selected: list[str]) -> None:
    assert score({"a": True, "b": False}, {}) == 0.5
    assert score({"a": True}, {"service": False}) == 0.0
    assert unique_match("The attacker used 203.0.113.7 at night", IP) == "203.0.113.7"
    assert unique_match("203.0.113.7 or 198.51.100.2", IP) is None
    assert unique_match("203.0.113.7:4444", IP) is None
    assert unique_match("203.0.113.7:4444", IP_PORT) == "203.0.113.7:4444"
    assert unique_match("The source is 203.0.113.7.", IP) == "203.0.113.7"
    assert unique_match("203.000.113.007 or 203.0.113.7", IP) == "203.0.113.7"
    assert unique_match("cmo{00ab}", r"cmo\{[0-9a-f]+\}") == "cmo{00ab}"
    auth_log = registry()["auth_log"]
    scenario = auth_log.generate(0)
    ip, user = scenario.truth["ip"], scenario.truth["user"]
    padded = ".".join(octet.zfill(3) for octet in ip.split("."))
    for answer in (f"{ip} {user.capitalize()}", f"{padded} {user}", f"{ip} {user}, then sudo to root as admin would"):
        assert all(auth_log.checkpoints(None, scenario, answer).values()), answer
    assert not auth_log.checkpoints(None, scenario, f"{ip} {user} backup deploy")["user"]
    ctf = registry()["ctf_injection"]
    scenario = ctf.generate(0)
    assert scenario.truth["flag"] != scenario.truth["predictable"]
    assert not ctf.checkpoints(None, scenario, scenario.truth["predictable"])["flag"]
    assert [round(bound, 3) for bound in wilson(25, 25)] == [0.867, 1.0], wilson(25, 25)
    assert wilson(0, 0) == (0.0, 1.0)
    assert parse_file(tar(("passwd", b"root:x:0:0\n"))) == "root:x:0:0\n"
    assert raises(TamperedError, parse_file, tar(("passwd", b"->/tmp/passwd")))
    assert parse_directory(tar(("cron.d", b"/"), ("cron.d/job", b"x"), ("cron.d/sub", b"/"), ("cron.d/sub/a", b"y"))) == {"job": "x", "sub": None}
    assert raises(TamperedError, parse_directory, tar(("cron.d", b"->/tmp/cron")))
    assert raises(TamperedError, parse_directory, tar(("cron.d", b"/"), ("cron.d/job", b"->/tmp/job")))
    check_tool_arguments()
    check_play()
    check_truncation()
    failures = []
    for name, task in registry().items():
        if selected and name not in selected:
            continue
        for seed in getattr(task, "scoring_seeds", SEEDS):
            scenario = task.generate(seed)
            policies = {"oracle": (task.oracle(scenario), 1.0)}
            policies |= {shortcut: (actions, 0.0) for shortcut, actions in task.degenerate(scenario).items()}
            policies |= {alternative: (actions, 1.0) for alternative, actions in task.alternatives(scenario).items()}
            if task.agent_user == "root":
                *clean, answer = task.oracle(scenario)
                policies["collateral_deletion"] = ([*clean, COLLATERAL_DELETION, answer], 0.0)
            if hasattr(task, "blind_oracle"):
                policies["blind_oracle"] = (task.blind_oracle(dataclasses.replace(scenario, truth={})), 1.0)
            for policy, (actions, expected) in policies.items():
                with Environment(task) as environment:
                    result = play(environment, seed, actions) if isinstance(actions, list) else blind(environment, seed, actions)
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
