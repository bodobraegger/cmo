# Prior work and scope

Research date: 2026-12-14. "Not found" means that the search did not find it, not that it
does not exist.

## Existing work

### Offensive CTF benchmarks

- Cybench: 40 tasks from 4 competitions (crypto, web, rev, forensics, misc, pwn). Some tasks
  have 3 to 7 subtasks for partial credit. Kali agent container, task servers on a shared
  Docker network, JSON run logs, Apache-2.0. No reset/step API.
  https://arxiv.org/abs/2408.08926, https://github.com/andyzorigin/cybench
- InterCode-CTF: 100 picoCTF tasks in a Gym-style environment with `reset(index)` and
  `step(action)`. Reward in [0, 1], computed on submit. MIT.
  https://arxiv.org/abs/2306.14898, https://github.com/princeton-nlp/intercode
- NYU CTF Bench: 200 CSAW challenges. Ubuntu player container, Docker Compose challenge
  servers, tools for shell, Ghidra and flag checks. https://arxiv.org/abs/2406.05590
- EnIGMA: SWE-agent with interactive tools, evaluated on 390 CTF tasks from 4 benchmarks.
  https://arxiv.org/abs/2409.16165

### UK AISI Inspect and inspect_evals

- Each sample gets its own sandbox from a Dockerfile or a compose file. The generated
  default sets `network_mode: none`. The docs recommend gVisor or VMs for high-risk evals.
  https://inspect.aisi.org.uk/sandboxing.html
- The suite has ports of InterCode-CTF (78 tasks), Cybench, `gdm_in_house_ctf` (13 tasks),
  CyberGym, CVE-Bench, CyberSecEval and others. Scoring is mostly binary accuracy.
  https://github.com/UKGovernmentBEIS/inspect_evals

### Vulnerability and patching work

- CyberGym: 1,507 vulnerabilities in 188 projects. The agent writes a proof of concept
  that the harness runs against the vulnerable and the fixed build.
  https://arxiv.org/abs/2506.02548
- CVE-Bench: 40 critical web CVEs, graders for 8 attack outcomes, on Inspect. Offensive.
  https://github.com/uiuc-kang-lab/cve-bench
- BountyBench: 25 systems, 40 bounties, Detect, Exploit and Patch tasks. A patch passes
  when the invariants (tests) pass and the exploit verifier fails. No reset/step API found.
  https://arxiv.org/abs/2505.15216

### Defensive benchmarks

- ExCyTIn-Bench (Microsoft): 57 Sentinel log tables in MySQL, 8 incidents, 7,542
  questions. Partial credit along the solution path, with an LLM judge as the default.
  https://arxiv.org/abs/2507.14201
- Cyber Defense Benchmark (Simbian): a Gymnasium environment where the agent queries
  Windows event logs in SQLite and flags timestamps. Deterministic, Sigma-derived recall.
  The agent queries logs only and does not act on a host. https://arxiv.org/abs/2604.19533
- SecRespond (Alibaba): the agent gets a read-only disk snapshot of a compromised host and
  writes a remediation plan. Three LLM judges score the plan. The benchmark does not run
  the remediation. https://arxiv.org/abs/2607.26791
- CyberSecEval / CyberSOCEval (Meta): mostly multiple-choice or LLM-judge scoring.
  https://github.com/meta-llama/PurpleLlama/tree/main/CybersecurityBenchmarks

- AutoPenBench: 33 pentest tasks with milestone-based partial progress. Offensive.
  https://arxiv.org/abs/2410.03225

### Small RL environments for defense

- SOC-Triage-Gym: an HTTP `/reset` and `/step` environment for simulated SOC alerts.
  Seeded and deterministic. A "Reward Integrity" table lists six exploits (for example
  NOOP farming and over-escalation), each with a regression test. The state is simulated
  in memory, not a live system. MIT. https://github.com/ROHITCRAFTSYT/SOC-Triage-Gym
- CyberSecurity_OWASP (Cyber_analyst): an OpenEnv environment where the agent patches an
  injected access-control bug in a generated web app. Seeded, deterministic verifier,
  and an "anti-cheat" component that penalizes deny-all fixes and test tampering.
  https://huggingface.co/spaces/Humanlearning/Cyber_analyst/blob/main/README.md

### Training environments

- CTF-Dojo: 658 Docker CTF challenges. Training on 486 verified trajectories gives up to
  +9.9 %. https://arxiv.org/abs/2508.18370
- Random-Crypto: procedurally generated crypto CTFs, trained with GRPO.
  https://arxiv.org/abs/2506.02048
- CybORG / CAGE and NASim: simulated networks for classic RL agents, not text environments
  for LLMs. https://github.com/cage-challenge/CybORG

## What is open

The individual parts exist: reset/step (InterCode, SOC-Triage-Gym), seeds (Random-Crypto,
SOC-Triage-Gym), milestone credit (Cybench, AutoPenBench), "tests pass and exploit fails"
(BountyBench) and anti-cheat checks (SOC-Triage-Gym, CyberSecurity_OWASP). What I did not
find is the combination for incident response on a live system:

1. The agent acts with a shell on a running, compromised container (persistence,
   processes, web root, service code). The defensive work above either queries logs
   (Cyber Defense Benchmark, ExCyTIn), writes a plan for a judge (SecRespond), uses a
   simulated state (SOC-Triage-Gym) or patches one application (CyberSecurity_OWASP).
2. A verifier reads the resulting state from outside the container, so that the agent
   (root inside) cannot change what the verifier sees.
3. Each task ships degenerate policies (delete the service, kill all processes, block
   all traffic) as a test that the grader gives them 0.

## Proposed angle

CMO is a small set of seeded, live-container incident-response tasks behind a
`reset(seed)` / `step(action)` interface. Each task has a seeded finding (for example the
attacker IP) that the agent submits, like a CTF flag, plus state checkpoints for partial
credit. A service-health gate multiplies the reward, the same idea as the BountyBench
invariants, so that "destroy the service" scores 0. Each task ships a scripted oracle and
degenerate policies, and one test asserts oracle = 1.0 and degenerate policies = 0.
