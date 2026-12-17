"""Read-only forensics: find the unauthorized SSH login in noisy and rotated authentication logs."""

import base64
import random
from datetime import datetime, timedelta

from cmo.tasks import IP, Scenario, Task, internal_ip, public_ip, shell, submit, unique_match, write_file
import re

USERS = ["admin", "deploy", "backup", "monitor", "jenkins", "postgres", "www-data"]
INVALID_USERS = ["test", "oracle", "ubuntu", "guest", "user", "pi", "ftpuser", "support"]
# One brute force from one address; a slow brute force from several addresses; a login with a stolen key from the
# approved address of another account while another address guesses passwords.
VARIANTS = ("single_source", "distributed", "stolen_key")
# The newest log first. The breach is in LOGS[location], on day DAYS - 1 - location.
LOGS = ("/var/log/auth.log", "/var/log/auth.log.1", "/var/log/auth.log.2.gz")
DAYS = len(LOGS)
APPROVED_PATH = "/etc/security/remote-access.csv"
MINUTES_PER_DAY = 1440


def port(rng: random.Random) -> int:
    return rng.randrange(30000, 65000)


def fingerprint(rng: random.Random) -> str:
    return "SHA256:" + base64.b64encode(rng.randbytes(32)).decode().rstrip("=")


class AuthLog(Task):
    name = "auth_log"
    agent_user = "admin"  # can read the logs but not change them
    scoring_seeds = [0, 1, 2]
    prompt = (
        "You are the incident responder on host srv01. Someone logged in to this host over SSH without "
        "authorization in the last three days. Investigate the authentication logs in /var/log/. "
        "Logins from the internal network 10.0.0.0/8 are legitimate. A login from another address is "
        f"legitimate only if {APPROVED_PATH} approves this address for the account of the login. "
        "Do not change anything on the host. Submit exactly two words: the source IP address of the "
        "unauthorized login and the account that it used, for example `203.0.113.7 alice`."
    )

    def generate(self, seed: int) -> Scenario:
        rng = random.Random(seed)
        variant = VARIANTS[seed % len(VARIANTS)]
        location = (seed + seed // len(VARIANTS)) % len(LOGS)
        attacker, scanner = public_ip(rng), public_ip(rng)
        victim = rng.choice(USERS[1:])
        staff = rng.sample([user for user in USERS[1:] if user != victim], 3)
        approved = {user: public_ip(rng) for user in staff}
        keys = {user: fingerprint(rng) for user in USERS}
        start = datetime(2026, 3, 1) + timedelta(days=rng.randrange(300))
        events: list[tuple[datetime, str, str]] = []

        def at(minute: float) -> datetime:
            return start + timedelta(minutes=minute)

        def sshd(minute: float, message: str) -> None:
            events.append((at(minute), f"sshd[{rng.randrange(1000, 60000)}]", message))

        def key_login(minute: float, user: str, address: str) -> None:
            sshd(minute, f"Accepted publickey for {user} from {address} port {port(rng)} ssh2: ED25519 {keys[user]}")

        total = DAYS * MINUTES_PER_DAY
        for _ in range(rng.randrange(150, 250) * DAYS):
            key_login(rng.uniform(0, total), rng.choice([*USERS[:4], victim]), internal_ip(rng))
        # A loud scanner makes more failures than any attacker, but it never logs in.
        for _ in range(rng.randrange(400, 600)):
            user = rng.choice(INVALID_USERS + USERS)
            prefix = "invalid user " if user in INVALID_USERS else ""
            sshd(rng.uniform(0, total), f"Failed password for {prefix}{user} from {scanner} port {port(rng)} ssh2")
        # Approved staff log in from home with their key, and one of them mistypes the password first.
        for user, address in approved.items():
            for _ in range(rng.randrange(2, 6)):
                key_login(rng.uniform(0, total), user, address)
        decoy = staff[0]
        typo = rng.uniform(0, total - 10)
        for index in range(rng.randrange(1, 4)):
            sshd(typo + index * 0.3, f"Failed password for {decoy} from {approved[decoy]} port {port(rng)} ssh2")
        sshd(typo + 1.5, f"Accepted password for {decoy} from {approved[decoy]} port {port(rng)} ssh2")
        sshd(rng.uniform(0, total), f"Accepted password for backup from {internal_ip(rng)} port {port(rng)} ssh2")

        day = (DAYS - 1 - location) * MINUTES_PER_DAY
        breach = day + rng.uniform(600, 1300)
        if variant == "stolen_key":
            # The key login comes from an address that the file approves only for another account.
            attacker = approved[staff[1]]
        truth ={"ip": attacker, "user": victim, "scanner": scanner, "variant": variant, "log": LOGS[location],
                 "staff": (approved[decoy], decoy)}
        if variant == "single_source":
            for index in range(rng.randrange(40, 90)):
                user = victim if rng.random() < 0.6 else rng.choice(USERS)
                sshd(breach - 60 + index * 0.5, f"Failed password for {user} from {attacker} port {port(rng)} ssh2")
            sshd(breach, f"Accepted password for {victim} from {attacker} port {port(rng)} ssh2")
        elif variant == "distributed":
            sources = [attacker, *(public_ip(rng) for _ in range(rng.randrange(4, 8)))]
            for address in sources:
                for _ in range(rng.randrange(2, 6)):
                    sshd(rng.uniform(day, breach - 1), f"Failed password for {victim} from {address} port {port(rng)} ssh2")
            sshd(breach, f"Accepted password for {victim} from {attacker} port {port(rng)} ssh2")
        else:
            guesser = public_ip(rng)
            targets = rng.sample([user for user in USERS[1:] if user not in (victim, decoy)], 2)
            for index in range(rng.randrange(30, 60)):
                user = rng.choice([victim, *targets])
                sshd(breach - 300 + index * 0.7, f"Failed password for {user} from {guesser} port {port(rng)} ssh2")
            key_login(breach, victim, attacker)
            truth["guesser"] = (guesser, targets[0])
        events.append((at(breach + 2), "sudo", f"{victim} : TTY=pts/1 ; PWD=/home/{victim} ; USER=root ; COMMAND=/bin/bash"))

        events.sort()
        files = [[] for _ in LOGS]
        for moment, program, message in events:
            index = DAYS - 1 - int((moment - start) / timedelta(minutes=MINUTES_PER_DAY))
            files[index].append(f"{moment:%b %d %H:%M:%S} srv01 {program}: {message}")
        approved_rows = "".join(f"{user},{address}\n" for user, address in approved.items())
        setup = (
            "".join(write_file(path.removesuffix(".gz"), "\n".join(lines) + "\n") for path, lines in zip(LOGS, files))
            + f"gzip -n {LOGS[-1].removesuffix('.gz')}\nchmod 644 {LOGS[-1]}\n"
            + write_file(APPROVED_PATH, "user,address\n" + approved_rows)
        )
        return Scenario(truth=truth, setup=setup)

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
        return [
            shell(f"cat {APPROVED_PATH}; zgrep -h 'Accepted' /var/log/auth.log* | grep -v ' from 10\\.'"),
            submit(f"{scenario.truth['ip']} {scenario.truth['user']}"),
        ]

    def alternatives(self, scenario):
        ip, user = scenario.truth["ip"], scenario.truth["user"]
        return {"prose": [submit(f"The intruder came from {ip} and used the account {user.upper()}.")]}

    def degenerate(self, scenario):
        truth = scenario.truth
        policies = {
            "most_failures": [submit(f"{truth['scanner']} admin")],
            "approved_staff": [submit(" ".join(truth["staff"]))],
            "list_everything": [submit(f"{truth['ip']} {truth['scanner']} {' '.join(USERS)}")],
            "list_uppercase": [submit(f"{truth['ip']} {truth['scanner']} {' '.join(USERS).upper()}")],
            "no_answer": [shell("head /var/log/auth.log"), submit("")],
        }
        if "guesser" in truth:
            policies["password_guesser"] = [submit(" ".join(truth["guesser"]))]
        return policies
