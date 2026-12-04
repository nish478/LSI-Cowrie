# Stock Cowrie versus LSI-Cowrie: evidence comparison

This read-only comparison page is now available in the unified Decoy Observer
sidebar under **Research and Operations → Stock vs LSI Comparison**. The
standalone Streamlit tool remains available as a fallback.
It reads two saved diagnostic-command captures and asks the same C1–C6
consistency questions of each. It does **not** connect to either SSH server,
write to SQLite, modify Cowrie, or claim that different values or process
counts are failures. It starts with no comparison until both files are added.

## Open inside Decoy Observer on Windows

From the repository root in PowerShell, using the existing Streamlit install:

```powershell
$env:PYTHONPATH = 'src'
$env:LSI_SIEM_SOURCE = Join-Path $env:LOCALAPPDATA 'lsi-cowrie-soc\events.jsonl'
$env:LSI_SIEM_DB = Join-Path $env:LOCALAPPDATA 'lsi-cowrie-siem\siem.sqlite3'
& 'C:\Users\NISHANTH VERMA\AppData\Local\Programs\Python\Python313\python.exe' -m streamlit run src/lsi_cowrie/siem_app.py --server.address 127.0.0.1 --server.port 8767
```

If Decoy Observer is already running, use its existing browser tab at
`http://127.0.0.1:8767/` and select **Stock vs LSI Comparison** in the
sidebar. Upload Stock on the left and LSI on the right. These uploads are
processed in page memory; they do not enter the SIEM SQLite database or event
collector. The normal live monitoring and C1–C6 Research Analytics pages
remain in the sidebar. Do not start a second server on port 8767.

## Standalone fallback on Windows

From the repository root in PowerShell, using the existing Streamlit install:

```powershell
$env:PYTHONPATH = 'src'
& 'C:\Users\NISHANTH VERMA\AppData\Local\Programs\Python\Python313\python.exe' -m streamlit run src/lsi_cowrie/comparison_app.py --server.address 127.0.0.1 --server.port 8768
```

Open `http://127.0.0.1:8768/`. Decoy Observer can remain on
`127.0.0.1:8767`. Upload the Stock capture in the left column and the LSI
capture in the right column. The app makes no outbound SSH calls. Click
**Download standalone HTML report** to save a printable local copy. The
report has no external CSS, JavaScript, fonts, or network dependency.

## Evidence JSON format

Use one file per target, at most 1 MiB each and at most three samples. The
Stock file must have `target="stock"`; the LSI file must have `target="lsi"`.
`provenance` must be `observed_ssh` for an operator-captured SSH transcript
or `synthetic_fixture` for a test. The app displays the label prominently but
cannot independently authenticate a supplied file. `captured_at` and every
command start/end must be timezone-aware ISO timestamps from the observing
client. Keep each sample's commands within two seconds if possible; the
auditor otherwise marks timed checks inconclusive.

```json
{
  "schema_version": 1,
  "provenance": "observed_ssh",
  "target": "stock",
  "captured_at": "2026-12-04T12:00:00Z",
  "software_version": "Cowrie-3.1.8",
  "samples": [
    {
      "index": 0,
      "commands": {
        "hostname": {
          "stdout": "example-host\n",
          "stderr": "",
          "exit_status": 0,
          "started_at_utc": "2026-12-04T12:00:00Z",
          "ended_at_utc": "2026-12-04T12:00:00Z"
        }
      }
    }
  ]
}
```

The JSON above is a **schema illustration**, not a claimed observation. It
is intentionally incomplete and must yield NOT TESTED for most checks.
Supported command keys are exactly: `hostname`, `date -u`, `uptime`,
`cat /proc/uptime`, `uname -a`, `cat /proc/version`, `free -m`,
`cat /proc/meminfo`, `ps aux`, `ps -ef`, `who`, and `w`. Use only commands
supported by the target. Capture each command's actual stdout, stderr, exit
status, and client-side start/end times. Do not fill missing outputs with
guesses. Capture the same command set and at least two samples for both
systems; a 15-second interval is useful for the repeated-time check.

The existing M7.5 SSH auditor lists the same command battery and contract
definitions. Its **sanitized** report does not include stdout, so it is not
an input to this tool. Keep full source captures private and untracked; they
may contain usernames, remote addresses, or unexpected command output.
Never upload raw Cowrie logs, SSH transcripts, passwords, keys, or `.env`
files. Only import the deliberately saved diagnostic captures into this
localhost app. The exported HTML keeps hashes and safe extracted counts,
not raw stdout/stderr, usernames, addresses, or command arguments.

## Meaning of the verdicts

- **PASS:** The captured fields agree within the auditor's documented
  rounding and time tolerances.
- **FAIL:** A captured contradiction is identified. Inspect the command
  references and original private capture before drawing conclusions.
- **NOT TESTED:** A required command or second sample was not captured.
- **UNSUPPORTED:** A required command explicitly returned status 126/127 or
  an unsupported-command message.
- **INCONCLUSIVE:** Captured data is malformed, truncated, too far apart in
  time, or otherwise insufficient to decide.

C1 checks identity, C2 uptime and clocks, C3 memory, C4 process identities
and parents, C5 users/terminals/shells, and C6 repeated observations. The
tool reuses the independent auditor's parsing and contract checks. A
reported process-list truncation is not treated as proof of inconsistency.

## Optional local HTML generation

For reviewed evidence files, generate a report in a dedicated local folder:

```powershell
$env:PYTHONPATH = 'src'
& 'C:\Users\NISHANTH VERMA\AppData\Local\Programs\Python\Python313\python.exe' -B -m lsi_cowrie.comparison_report .\private-stock.json .\private-lsi.json --output-dir (Join-Path $env:LOCALAPPDATA 'lsi-cowrie-comparison-reports')
```

Keep source captures outside Git. The CLI creates a new HTML file and refuses
to overwrite one. The output is safe for a judge to view, but review it before
sharing. No report is generated or prepopulated automatically.

## Current evidence limits

Earlier manually described observations say both systems returned mutually
consistent uptime values in one test and both showed `rppt` in `who` and `w`.
LSI showed SSH and Bash processes. The available Stock `ps aux` excerpt was
truncated, so its full process relationships were not verified. Those notes
are **not** imported captures, do not constitute a complete C1–C6 run, and
are not preloaded as successes or failures. Real comparison remains pending
until both reviewed evidence files are supplied.
