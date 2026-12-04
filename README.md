# LSI-Cowrie

LSI-Cowrie is a defensive SSH deception research project by NULL-FORGERS. Its shared virtual-state engine renders identity, clock, memory, process, and session observations from one coherent snapshot. A small adapter binds supported commands and `/proc` reads into Cowrie while leaving stock authentication and other command handling in place.

The independent SSH auditor checks six consistency contracts (C1 identity, C2 time, C3 memory, C4 processes, C5 sessions, C6 sampling) from command output. A rule-based SOC analyzer classifies correlated inspection patterns without asserting hostile intent. A local dark-theme browser dashboard reads sanitized Cowrie JSON events through a Python API. The synthetic A/B/C evaluation is a controlled fixture comparison, not a measurement of unmodified stock Cowrie.

M7.8 adds a separate, defensive authentication-pattern analyzer. It normalizes sanitized login and session events with a bounded, reusable process pool, then evaluates five deterministic rules on the merged timeline. The dashboard shows observed authentication counts and explainable alerts. An optional offline synthetic benchmark is labeled separately from live measurements. See [M7.8 implementation guide](deployment/m78/README.md).

The lab architecture is: authorized Red Team SSH laptop ? Kali VirtualBox VM running the separate `lsi-cowrie-demo` container ? Cowrie JSON log ? unprivileged SOC reader and sanitized export ? authenticated VirtualBox guest-to-host copy ? localhost dashboard on the ASUS Blue Team laptop. `cowrie-pilot` remains the separate stock baseline. See [Kali deployment](deployment/m71/README.md) and [SOC dashboard setup](deployment/m74/WEB-DASHBOARD.md).

## Local development

Python 3.11+ is required for the Cowrie 3.1.8 deployment. The unit tests and offline demo use only Python's standard library; Docker runs inside Kali, not on Windows. From this directory:

```powershell
$env:PYTHONPATH = 'src'
python -B -m unittest discover -s tests -v
python -B -m lsi_cowrie.demo
```

The code and offline tests are implemented. Earlier lab reports described local and two-laptop SSH demonstrations, but this repository does not contain their raw evidence. The current Kali-to-Windows SOC transfer and browser feed still require live verification in that lab. The dashboard must not be called live-verified until observed Red Team commands appear automatically in the browser. Use this project only for authorized defensive research on the private lab network. Do not commit or publish credentials, raw honeypot logs, SSH recordings, or identifiable visitor data.

The [M7.9 Vercel preparation guide](deployment/m79/README.md) describes a protected cloud dashboard and an optional outbound-only, aliased event feed. Cloud live ingestion is disabled by default. Local tests do not establish a hosted deployment or a verified Kali-to-Vercel feed.

The separate [M7.9 LSI-SIEM guide](docs/M7.9-LSI-SIEM.md) covers a local SQLite collector and optional Streamlit dashboard. It consumes the existing sanitized Windows export, stores source/session aliases and approved command metadata, and reuses the probe and authentication rules. It is a research-oriented lightweight SIEM, not a replacement for an enterprise SIEM. The two M7.9 guides describe separate workstreams; neither changes the Cowrie container or the C1–C6 engine.

The [M7.5 independent SSH audit guide](docs/M7.5-INDEPENDENT-AUDITOR.md) describes an authorized loopback runner for the existing black-box C1–C6 auditor. It can compare actual stock and LSI endpoints using identical criteria, export command fingerprints without raw SSH output, and add target-labeled verdict history to the SIEM. Offline tests do not establish live stock-versus-LSI results.

## Historical milestone notes

The sections below document implementation choices and earlier offline milestones. Their historical status statements do not supersede the current overview above.

From this project directory in Windows PowerShell, using the verified Python 3.13.3 interpreter:

```powershell
$env:PYTHONPATH = 'src'
& 'C:\Users\NISHANTH VERMA\AppData\Local\Programs\Python\Python313\python.exe' -B -m unittest discover -s tests -v
& 'C:\Users\NISHANTH VERMA\AppData\Local\Programs\Python\Python313\python.exe' -B -m lsi_cowrie.demo
```

`load_persona('config/persona.json')` returns a frozen Persona with immutable process templates. All canonical JSON keys and baseline process fields are required except `operating_system`, which defaults to `GNU/Linux`. Unknown keys, invalid types (including booleans for numbers), nonfinite numbers, duplicate PIDs, invalid boot offsets, and inconsistent legacy aliases are rejected with ValueError. Legacy `distribution` and `memory_total_kib` remain in the default JSON as aliases for `distro` and `ram_total_kib`.

`VirtualMachine.from_persona(persona, wall_now=epoch_seconds, monotonic_fn=clock)` establishes one UTC wall-time anchor and boot epoch. The legacy constructor still accepts timezone-aware datetime and monotonic callbacks. Registry mutations and snapshot creation share a lock. Every clock read is checked against the highest observed monotonic reading. ClockRegressionError inherits both ValueError and RuntimeError to preserve the original tests.

`add_process(pid, owner, name, **metadata)` stamps the current synthetic time. Metadata supports ppid, cpu_percent, mem_percent, vsz_kib, rss_kib, tty, stat, and cpu_time_seconds. PID 1 cannot be removed; unknown removals raise KeyError. Process records expose canonical user/command/start_time plus legacy owner/name/started_at properties. Snapshots expose epoch boot_time/current_time and retain datetime boot_at/now.

The M1 pure renderers accept one Snapshot: date_u, uptime, proc_uptime, and ps_aux. Output uses UTC and English calendar names independently of host locale. Idle time is uptime * cpu_cores * idle_ratio; it is synthetic aggregate CPU idle time and may exceed uptime. Process CPU values and load averages are configured synthetic values, not host measurements. Process `%MEM` is derived from RSS and total RAM; the persona's legacy `mem_percent` hints are validated but superseded.

The deterministic demo samples the supplied 2026-11-28 14:22 UTC anchor, advances 15 seconds, and opens a second synthetic SSH session. Each command bundle uses one atomic snapshot. The default 6,300,000-second uptime places boot at 2026-09-16 16:22 UTC; PID 1 renders Sep16. The internal C2/C4 helper checks chronology and output structure; it is not an independent SSH auditor.

## M2.1: identity and memory accounting

`hostname`, `uname_a`, and `proc_version` use the identity on the same Snapshot. The `/proc/version` builder and distro-labelled GCC/binutils strings are synthetic attribution, not the host toolchain or verified pilot evidence.

`MemorySnapshot` is frozen and validates exact KiB accounting on every observation. The requested C3 convention is `used = base_used + sum(active process RSS)` and `total = used + free + buffers + cached + sreclaimable`. Process RSS represents private, non-overlapping pages in this model. Shared/tmpfs pages are a subset of Cached, so they are not allocated twice. Available RAM is `free + buffers + cached + sreclaimable - shared`; remaining cache is treated as fully reclaimable, with no further watermark reserve. This is a deterministic approximation, not a complete kernel memory estimator.

All configured KiB values are nonnegative exact integers, RAM total is positive, swap used cannot exceed swap total, and baseline allocations cannot exceed RAM. Disabled swap is supported. `add_process` checks free RAM while holding the registry lock before inserting a record; RSS exceeding free RAM raises ValueError. Exact-capacity allocation is allowed. Removing a process releases its RSS. No implicit swapping or cache eviction is performed.

`free_m` and `proc_meminfo` use only `snapshot.memory`. KiB accounting is exact; MiB columns use integer division by 1024, so independently rounded columns may differ by up to 2 MiB for RAM or 1 MiB for swap. Swap used is available on MemorySnapshot and in `free_m`; `/proc/meminfo` retains standard SwapTotal/SwapFree fields, whose difference gives swap used.

Meminfo subcategories are deterministic: process RSS is AnonPages; shared cache is Shmem; half of nonshared cache is active; the remainder and buffers are inactive. One eighth of non-process used RAM is unreclaimable slab; remaining baseline overhead represents other kernel allocations. KReclaimable equals SReclaimable and Slab equals SReclaimable + SUnreclaim. SwapCached, Dirty, Writeback, and Mapped are zero in this model. Subcategories overlap and must not all be added together.

The profile without sessions has 3959 MiB total: 752 used + 974 free + 2233 buff/cache. Unit tests verify a 20 MiB dynamic allocation and exact restoration after removal, identity propagation, allocation rejection, rounding, and concurrent capacity checks. All original M1/M2.1 tests remain unchanged.

## M2.2: session registry (C4, C5, C6)

`open_session(session_id, user='root', remote_host='127.0.0.1', *, tty=None, sshd_rss_kib=5120, shell_rss_kib=4096)` validates all inputs and the combined RSS budget before changing state. It creates a frozen Session and two processes at exactly the same virtual instant: a worker `sshd: user@pts/N` under the baseline sshd daemon (or PID 1), and a `-bash` shell under that worker. Worker TTY is `?`; shell TTY is the allocated terminal. Defaults cost 9 MiB per session. Names and remote hosts must be nonempty single tokens; commands may contain spaces but not control characters.

The lowest unused terminal is allocated automatically. Explicit terminals must be canonical `pts/N` names and unique among active sessions. Automatic PIDs always exceed all previously allocated PIDs, including removed processes and explicit legacy `add_process` calls. Legacy callers can still supply lower or reused explicit PIDs; this never lowers the automatic allocation counter. Session IDs may be reused after close; active IDs must be unique.

`touch_session(session_id, command=None)` updates activity and optionally WHAT without changing login time or spawning a foreground process. `close_session(session_id)` atomically removes the worker, shell, and every currently attached descendant, releasing their RSS. Unknown session IDs raise KeyError. Direct removal of active session roots or their daemon is rejected; close sessions first. All registry operations and snapshots share the engine's lock, so observers cannot see a half-created or half-closed session. Insufficient memory consumes no PID, terminal, clock observation, or registry state.

Snapshots contain immutable session tuples ordered by numeric TTY index. For compatibility with the 40 existing tests, an engine that has never successfully opened a session retains the legacy `active_users=1` value and an empty sessions tuple. After the first successful open, active_users is always len(sessions), including zero after the last close. Thus an untouched legacy snapshot has no who rows but still reports its legacy user count; registered session snapshots use the actual count throughout.

`ps_ef`, `who`, and `w` are pure Snapshot renderers. ps -ef has eight columns, a shared UTC start-date rule with ps aux, and HH:MM:SS CPU time. who uses UTC login dates. w begins with the exact uptime line and shows last-activity idle time and current_command; JCPU and PCPU both use shell CPU time in this milestone. Idle/CPU values below 60 seconds use `N.00s`, otherwise `MM:SS`. This registry models sessions in memory and does not run a network SSH server.

The demo starts with sess-1 on pts/0 from 192.168.56.101, opens sess-2 on pts/1 from 192.168.56.102 after 15 seconds, and touches sess-2 with `ps -ef`. It displays one then two users and 761 then 770 MiB used RAM. Closing sess-2 restores the exact first-sample memory and user count; closing sess-1 leaves zero users and restores the original 752 MiB used baseline. Tests also cover three sessions, descendants, terminal reuse, PID ordering, midnight formatting, clock errors, and concurrent allocation/closure.

## M3/M4: adapter and independent SSH auditor

`CowrieAdapter` binds selected Cowrie command classes and dynamic `/proc` reads to an authenticated channel. Its module docstring documents attachment and cleanup. `hostname` is also bound for C1 auditing. Existing stock handlers, authentication and logging remain outside the auditor. Live Cowrie deployment has not been validated by these offline tests.

`SSHAuditor` imports no engine, adapter, persona or renderer. It consumes only `SSHTransport.execute(command, timeout=...) -> CommandResult(stdout, stderr, exit_status)` and client-side timestamps. Its standard suite contains hostname, date -u, uptime, cat /proc/uptime, uname -a, cat /proc/version, free -m, cat /proc/meminfo, ps aux, ps -ef, who and w. Every observation retains raw text, exit status, errors and UTC/monotonic capture times. `run(samples=2, interval=1)` returns a JSON-serializable report; `format_audit_report` renders the summary and `audit_report_json` serializes the full evidence without credentials.

For a real authorized endpoint, use `SSHAuditor(host=..., port=2222, username=..., password=..., key_filename=..., known_hosts=...)` as a context manager. Paramiko is imported lazily and must already be installed for that mode. Unknown host keys are rejected. The transport drains both output streams, limits output to 1 MiB, bounds command waits and closes each exec channel. An injected Paramiko client remains caller-owned. SSH exec channels can create transient server processes/sessions; an observation race is not evidence of a coherent stable host.

The offline demo uses `AdapterSSHSimulation`, a separate command transport. The simulated server opens a second session between two samples 15 seconds apart. The auditor receives only command results and its injected client clock. No network connection or package installation is needed for the demo or tests.

Contract interpretation and default tolerances:

- C1 compares hostname with uname, and parses kernel release/version independently from uname and proc/version. Build host attribution is not assumed to equal the runtime hostname.
- C2 permits 2 seconds of clock skew and compares displayed uptime as a 60-second interval. Time-sensitive command groups spanning more than 2 client-side seconds are INCONCLUSIVE.
- C3 uses the locked used/free/cache partition. RAM totals allow 2 MiB rounding discrepancy, swap 1 MiB, and cross-command fields 1 MiB. KiB memory bounds and slab partitions are checked exactly.
- C4 checks PID identities, parents, cycles and boot bounds. HH:MM starts represent a minute and MmmDD starts a day, with the most recent possible year; same-boot-day processes are not falsely rejected. Missing parents or different observed PID sets are INCONCLUSIVE. Exact ages and lifetime history cannot be established from these coarse outputs.
- C5 compares uptime/w counts, who/w terminal identities and login times, and interactive shells in both process tables. Empty/malformed evidence does not silently pass.
- C6 requires multiple observations with positive client elapsed time, increasing uptime consistent with that time, matching wall-time evolution, stable configured RAM/swap totals, and non-regressing terminal login times. Used-memory changes unexplained by observed RSS within 1024 KiB are INCONCLUSIVE because unobserved kernel activity is possible. Each sample must also satisfy C1-C5.

PASS means observed consistency at the declared precision. Parse failures, unsupported output formats, missing commands, transport failures and insufficient temporal evidence produce INCONCLUSIVE. Parsed contradictions produce FAIL. No offline result establishes live SSH correctness, resilience, or comparative effectiveness. M5 baseline comparison, probe analysis and SOC features are not implemented here.

## M5: synthetic A/B/C comparison

`python -B -m lsi_cowrie.demo` runs three fresh trials per system. Each trial
executes the unchanged M4 auditor's twelve commands at three logical instants
15 seconds apart, opening and closing a second session (1 -> 2 -> 1).

A is a frozen mock transcript, not a measured stock Cowrie deployment.
`config/comparison_fixture.json` was captured once from the default C persona
at 2026-11-28 14:22 UTC with one session; A and B load this text without an
engine dependency. B deliberately models separate update paths: date advances,
uptime has an offset and different rate, proc uptime/memory remain cached,
free allocates independently, PID 1's start moves independently of its children,
and who receives lifecycle events while other session views remain stale.
This is a controlled fault-injection comparison, not evidence that an
unmodified Cowrie release exhibits these exact faults.

```python
from lsi_cowrie import run_comparison, comparison_report_json
report = run_comparison(trials=3, interval=15)
json_text = comparison_report_json(report)
```

Reports retain every audit, raw command output, timestamp, event schedule,
per-request measurement, contract/check tally and C/B per-command latency ratio.
FAIL frequency is failed contract verdicts divided by six contracts per trial;
check tallies include C6's inherited failures and are not independent bug counts.

System order rotates across trials. Handler latency uses perf_counter_ns and CPU
uses process_time_ns; these are actual local measurements, separate from the
logical audit clock. CPU resolution may produce zero for short requests. A fresh
instrumented replay measures peak incremental traced Python bytes per request.
It does not measure RSS, total allocations, server startup or network overhead.
Instrumentation overhead is included. The harness requires exclusive tracemalloc
ownership and refuses to disturb an existing tracer.

Default configurable smoke-test budgets for C are 10,000 microseconds mean
latency, 10,000 microseconds mean CPU time, and 1 MiB peak incremental traced
memory. These are explicit local acceptance budgets, not production SLOs or a
claim of performance parity with static lookup. Every exceeded budget and every
non-PASS C contract is recorded as a regression; a non-PASS memory replay is also
recorded. The hypothesis is supported only if C has fewer FAIL contracts than B
and no regressions. Missing evidence stays INCONCLUSIVE. The tests deliberately
substitute faulty C implementations and zero budgets to verify negative findings.
# Unified Decoy Observer dashboard

The local Streamlit landing page is now **Decoy Observer**, with SIEM tools in
sidebar navigation. See [M7.10 dashboard setup](docs/M7.10-UNIFIED-DASHBOARD.md).
The [Stock vs LSI evidence comparison](docs/STOCK_VS_LSI_COMPARISON.md) is
also available in its Research and Operations sidebar group.

## Living Decoy Noise Engine prototype

The opt-in [LDNE prototype](docs/M7.11-LIVING-DECOY-NOISE.md) adds bounded,
deterministic virtual workloads to the shared snapshot and a separate
synthetic Decoy Activity panel. It is off by default. Offline consistency
checks do not establish improved deception effectiveness in a live SSH lab.

## Windows live-event sync

The [M7.12 sync guide](docs/M7.12-LIVE-EVENT-SYNC.md) documents the timed,
validated VirtualBox guestcontrol pull and how Decoy Observer marks stale
open-session observations as unconfirmed. Real Kali-to-Windows verification
remains an operator task.
