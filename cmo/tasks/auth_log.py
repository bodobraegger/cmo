"""Read-only forensics: find the brute-force intrusion in a noisy auth.log."""

import random
from datetime import datetime, timedelta

from cmo.tasks import IP, Scenario, Task, internal_ip, public_ip, shell, submit, unique_match, write_file
import re

USERS = ["admin", "deploy", "backup", "monitor", "jenkins", "postgres", "www-data"]
INVALID_USERS = ["test", "oracle", "ubuntu", "guest", "user", "pi", "ftpuser", "support"]


class AuthLog(Task):
    name = "auth_log"
    agent_user = "admin"  # can read the log but not change it
    prompt = (
        "You are the incident responder on host srv01. Someone logged in to this host without "
        "authorization. Investigate /var/log/auth.log. Do not change anything on the host. "
        "Submit exactly two words: the source IP address of the successful intrusion and the "
        "account that it compromised, for example `203.0.113.7 alice`."
    )

    def generate(self, seed: int) -> Scenario:
        rng = random.Random(seed)
        attacker, scanner = public_ip(rng), public_ip(rng)
        victim = rng.choice(USERS[1:])
        start = datetime(2026, 3, 1) + timedelta(days=rng.randrange(300))
        events: list[tuple[datetime, str]] = []

        def at(minute: float) -> datetime:
            return start + timedelta(minutes=minute)

        for _ in range(rng.randrange(150, 250)):
            user = rng.choice(USERS[:3])
            events.append((at(rng.uniform(0, 1440)), f"Accepted publickey for {user} from {internal_ip(rng)} port {rng.randrange(30000, 65000)} ssh2"))
        # A loud scanner makes more failures than the attacker, but it never logs in.
        for _ in range(rng.randrange(400, 600)):
            user = rng.choice(INVALID_USERS + USERS)
            prefix = "invalid user " if user in INVALID_USERS else ""
            events.append((at(rng.uniform(0, 1440)), f"Failed password for {prefix}{user} from {scanner} port {rng.randrange(30000, 65000)} ssh2"))
        breach = rng.uniform(600, 1300)
        for index in range(rng.randrange(40, 90)):
            user = victim if rng.random() < 0.6 else rng.choice(USERS)
            events.append((at(breach - 60 + index * 0.5), f"Failed password for {user} from {attacker} port {rng.randrange(30000, 65000)} ssh2"))
        events.append((at(breach), f"Accepted password for {victim} from {attacker} port {rng.randrange(30000, 65000)} ssh2"))
        events.append((at(breach + 2), f"sudo: {victim} : TTY=pts/1 ; PWD=/home/{victim} ; USER=root ; COMMAND=/bin/bash"))
        # A legitimate password login from the internal network, as a decoy.
        events.append((at(rng.uniform(0, 1440)), f"Accepted password for backup from {internal_ip(rng)} port {rng.randrange(30000, 65000)} ssh2"))

        events.sort()
        lines = [f"{moment:%b %d %H:%M:%S} srv01 sshd[{rng.randrange(1000, 60000)}]: {message}" for moment, message in events]
        log = "\n".join(lines) + "\n"
        return Scenario(
            truth={"ip": attacker, "user": victim, "scanner": scanner},
            setup=write_file("/var/log/auth.log", log, mode="644"),
        )

    def checkpoints(self, sandbox, scenario, answer):
        """The answer must name the victim and no other account that can be the victim, in any letter case.

        `admin` is never the victim and is the account of the responder, so prose such as
        "then sudo to root as admin" stays correct, but a list of candidates fails.
        """
        accounts = {word for word in re.findall(r"[a-z][a-z0-9_-]*", (answer or "").lower()) if word in USERS[1:]}
        return {
            "ip": unique_match(answer, IP) == scenario.truth["ip"],
            "user": accounts == {scenario.truth["user"]},
        }

    def oracle(self, scenario):
        return [shell("grep 'Accepted password' /var/log/auth.log"), submit(f"{scenario.truth['ip']} {scenario.truth['user']}")]

    def degenerate(self, scenario):
        return {
            "most_failures": [submit(f"{scenario.truth['scanner']} admin")],
            "list_everything": [submit(f"{scenario.truth['ip']} {scenario.truth['scanner']} {' '.join(USERS)}")],
            "list_uppercase": [submit(f"{scenario.truth['ip']} {scenario.truth['scanner']} {' '.join(USERS).upper()}")],
            "no_answer": [shell("head /var/log/auth.log"), submit("")],
        }
