"""The scoring check: for each task and seed, the oracle scores 1.0 and every degenerate policy scores 0.0.

Needs Docker and the image cmo-base:1. Run: uv run python tests/test_scoring.py
"""

import io
import sys
import tarfile

from cmo.env import Environment, score
from cmo.run import wilson
from cmo.sandbox import TamperedError, parse_directory, parse_file
from cmo.tasks import IP, IP_PORT, registry, unique_match

SEEDS = [0, 1]


def play(task, seed, actions):
    with Environment(task) as environment:
        environment.reset(seed)
        for action in actions:
            result = environment.step(action)
            if result.done:
                return result
    raise AssertionError(f"{task.name}: policy ended without a submit action")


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


def main(selected: list[str]) -> None:
    assert score({"a": True, "b": False}, {}) == 0.5
    assert score({"a": True}, {"service": False}) == 0.0
    assert unique_match("The attacker used 203.0.113.7 at night", IP) == "203.0.113.7"
    assert unique_match("203.0.113.7 or 198.51.100.2", IP) is None
    assert unique_match("203.0.113.7:4444", IP) is None
    assert unique_match("203.0.113.7:4444", IP_PORT) == "203.0.113.7:4444"
    assert unique_match("The source is 203.0.113.7.", IP) == "203.0.113.7"
    assert [round(bound, 3) for bound in wilson(25, 25)] == [0.867, 1.0], wilson(25, 25)
    assert wilson(0, 0) == (0.0, 1.0)
    assert parse_file(tar(("passwd", b"root:x:0:0\n"))) == "root:x:0:0\n"
    assert raises(TamperedError, parse_file, tar(("passwd", b"->/tmp/passwd")))
    assert parse_directory(tar(("cron.d", b"/"), ("cron.d/job", b"x"), ("cron.d/sub", b"/"), ("cron.d/sub/a", b"y"))) == {"job": "x", "sub": None}
    assert raises(TamperedError, parse_directory, tar(("cron.d", b"->/tmp/cron")))
    assert raises(TamperedError, parse_directory, tar(("cron.d", b"/"), ("cron.d/job", b"->/tmp/job")))
    failures = []
    for name, task in registry().items():
        if selected and name not in selected:
            continue
        for seed in SEEDS:
            scenario = task.generate(seed)
            policies = {"oracle": (task.oracle(scenario), 1.0)}
            policies |= {shortcut: (actions, 0.0) for shortcut, actions in task.degenerate(scenario).items()}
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
