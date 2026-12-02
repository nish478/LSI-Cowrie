# M7.8: parallel authentication-pattern analysis

The existing `LiveLogReader` is the sole Cowrie JSON parser. It retains only
allowlisted display fields; passwords and tokens are dropped before state or
Windows export. The browser backend copies these sanitized records into a
background analysis task. `ParallelEventAnalyzer` reuses a bounded
`ProcessPoolExecutor`, normalizes chunks, then merges and sorts all records
before `BruteForceDetector` runs sliding-window rules. One worker uses a
sequential reference path. Worker startup or failure falls back to sequential
normalization; the API continues serving its latest completed result.

Rules use configurable `DetectionConfig` positive integer thresholds and
cooldown seconds. BF-01 counts failed logins from one source; BF-02 counts all
authentication events from one source; BF-03 requires observed connect/close
records and authentication in overlapping open sessions; BF-04 counts sources
that each cross a threshold in the same window; BF-05 compares successive
window rates. BF-04 is correlation only, never proof of coordination. Any alert
is a review signal, not a probability of malicious intent. Missing source or
timing evidence suppresses applicable alerts. Source IP may be inherited from
the matching session-connect event, never guessed. Identical sanitized records
are deduplicated, which can undercount truly distinct same-second attempts.

The threat panel shows observed login counts, failures, observed span rate,
source counts, rule distribution, and live normalization time. `active_workers`
is zero after an analysis job ends; `workers_used_last_batch` records the last
mode. The API never runs the process pool on the request thread. Existing SOC
panels and C1-C6 state/auditor paths are unchanged.

## Offline demonstration on Windows

From the project root in PowerShell:

```powershell
$env:PYTHONPATH = 'src'
python -B -m lsi_cowrie.parallel_demo --size 10000 --chunk-size 256 --workers 1 2 4 --output "$env:LOCALAPPDATA\lsi-cowrie-soc\synthetic-benchmark.json"
python -B -m unittest discover -s tests -q
```

The output is synthetic and contains no credentials or network activity. The
benchmark measures `perf_counter()` wall duration including worker startup and
IPC. It checks normalized output equivalence. It does not benchmark login
traffic, the detector, or live SSH. Process overhead may exceed the savings;
parallel speedup must be read from the actual run.

## Dashboard

Keep the existing [Kali-to-Windows sanitized export](../m74/WEB-DASHBOARD.md)
running. On Windows, in a second PowerShell terminal at the project root:

```powershell
$env:PYTHONPATH = 'src'
$socDir = Join-Path $env:LOCALAPPDATA 'lsi-cowrie-soc'
python -B -m lsi_cowrie.soc_web --log (Join-Path $socDir 'events.jsonl') --state (Join-Path $socDir 'web-state.json') --workers 2 --chunk-size 256 --benchmark (Join-Path $socDir 'synthetic-benchmark.json')
```

Open `http://127.0.0.1:8765/`. Omit `--benchmark` if no synthetic result should
appear. The API remains bound to localhost. This implementation was tested
offline on Windows; real Kali-to-Windows arrival and live dashboard appearance
remain operator verification tasks. It does not alter Cowrie authentication,
containers, ports, forwarding, or historical logs.
