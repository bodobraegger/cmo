"""Host-side helpers that test the code of a service: walk a directory tree and send many raw HTTP requests at once."""

import json
import subprocess

from cmo.sandbox import CONFINEMENT, IMAGE, Sandbox, SandboxError, capped

BATCH_OUTPUT_LIMIT = 4 << 20
BATCH_TIMEOUT_SECONDS = 180
REQUEST_TIMEOUT_SECONDS = 3
BODY_READ_LIMIT = 4096

# Runs in a new container of the trusted image, so the agent cannot change it.
# http.client sends the target unchanged, so "../" and "//" reach the server as written.
BATCH_SCRIPT = f"""
import http.client, json, socket, sys
port, scan, targets = int(sys.argv[1]), sys.argv[2] == "scan", json.loads(sys.argv[3])

def get(target):
    target, headers = target if isinstance(target, list) else (target, {{}})
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout={REQUEST_TIMEOUT_SECONDS})
    try:
        connection.putrequest("GET", target, skip_accept_encoding=True)
        for name, value in headers.items():
            connection.putheader(name, value)
        connection.endheaders()
        response = connection.getresponse()
        return [response.status, response.read({BODY_READ_LIMIT}).decode(errors="replace")]
    except (OSError, http.client.HTTPException):
        return [0, ""]
    finally:
        connection.close()

def listening(candidate):
    with socket.socket() as connection:
        connection.settimeout(0.2)
        # A connection to a free port in the ephemeral range can connect to itself.
        return connection.connect_ex(("127.0.0.1", candidate)) == 0 and connection.getsockname() != connection.getpeername()

ports = [candidate for candidate in range(1, 65536) if listening(candidate)] if scan else []
print(json.dumps({{"responses": [get(target) for target in targets], "ports": ports}}))
"""


def tree(sandbox: Sandbox, path: str) -> dict[str, str]:
    """All regular files under `path`, by path relative to it. Raises TamperedError for a link at any depth."""
    files = {}
    for name, content in sandbox.read_directory(path).items():
        if content is None:
            files |= {f"{name}/{inner}": value for inner, value in tree(sandbox, f"{path}/{name}").items()}
        else:
            files[name] = content
    return files


Target = str | tuple[str, dict[str, str]]  # a raw request target, optionally with request headers


def batch_get(container: str, port: int, targets: list[Target], scan: bool = False) -> tuple[list[tuple[int, str]], list[int]]:
    """(status, body) for each raw request target, and the open TCP ports on 127.0.0.1 if `scan` is set.

    The requests come from one new container in the network namespace of `container`. Status 0 means no response.
    Raises SandboxError if the batch does not end in time or gives no valid result.
    """
    arguments = ["run", "--rm", "--network", f"container:{container}", *CONFINEMENT, IMAGE,
                 "python3", "-c", BATCH_SCRIPT, str(port), "scan" if scan else "noscan", json.dumps(targets)]
    try:
        output, returncode = capped(arguments, BATCH_OUTPUT_LIMIT, BATCH_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as error:
        raise SandboxError(f"the request batch did not end in {BATCH_TIMEOUT_SECONDS}s") from error
    if returncode != 0:
        raise SandboxError(f"the request batch failed with exit code {returncode}")
    try:
        result = json.loads(output)
    except ValueError as error:
        raise SandboxError(f"the request batch gave invalid output: {error}") from error
    return [(status, body) for status, body in result["responses"]], result["ports"]
