# Live Stock vs LSI command observations

The **Live Stock vs LSI** page is in Decoy Observer's **Research and
Operations** sidebar. It reads two distinct sanitized JSONL files. The
existing LSI file is `LSI_SIEM_SOURCE`; the separate Stock file defaults on
Windows to `%LOCALAPPDATA%\lsi-cowrie-stock-soc\stock-events.jsonl` (override
with `LSI_STOCK_EVENTS_SOURCE`). The page never writes to SQLite or changes
the existing LSI collector. These records show what SSH clients entered;
they do not automatically prove what the honeypots returned. Use the separate
**Stock vs LSI Comparison** evidence page for C1–C6 output checks.

## Optional Stock companion on Kali

The actual JSON log path in `cowrie-stock-remote` has **not** been verified
from Windows. Before starting, confirm the container is running with a
read-only Docker query:

```sh
sudo docker ps --filter name='^/cowrie-stock-remote$' --format '{{.Names}} {{.Status}}'
```

The Stock image may not have a shell. Do **not** use `docker exec sh` to find
the log. Use `docker inspect` to check its working directory, then test a
candidate full path with a read-only `docker cp` archive listing. The listing
prints only an archive member name, never raw JSON events:

```sh
set -o pipefail
sudo docker inspect --format '{{.Config.WorkingDir}}' cowrie-stock-remote
sudo docker cp 'cowrie-stock-remote:/CONFIRMED/ABSOLUTE/PATH/var/log/cowrie/cowrie.json' - | tar -tf -
```

If Docker reports that the candidate path is absent, use the image's
documented working directory or mounted log path to form another candidate.
Do not start the companion until the copy succeeds. No container shell is
required. If no path can be confirmed, report the missing Stock log as a
deployment blocker rather than changing the container. The page will display
**DISCONNECTED / Waiting for sanitized data**. Do not point the Stock column
at the LSI export.

After confirming the full container path, run this **new, optional** companion
in its own Kali terminal. It only performs `sudo -n docker cp` against
`cowrie-stock-remote`, writing a private user-owned snapshot; the existing
`soc_live` sanitizer runs unprivileged and exports a separate Stock JSONL.
The project shared folder remains read-only. This does not alter any container
or the LSI monitoring process.

```sh
cd /media/sf_LSI-COWRIE/LSI-Cowrie-Milestone1-Starter/LSI-Cowrie-Starter
stock_runtime="${XDG_RUNTIME_DIR:-/tmp}/lsi-cowrie-stock-soc-$(id -u)"
mkdir -p "$stock_runtime" && chmod 700 "$stock_runtime"
sudo -v
PYTHONPATH=src python3 -B -m lsi_cowrie.stock_snapshot --once --log-path '/CONFIRMED/ABSOLUTE/PATH/var/log/cowrie/cowrie.json' --dest "$stock_runtime/cowrie.json"
stat -c '%U %a %s %n' "$stock_runtime/cowrie.json"
# If the one-time read succeeds, start the optional ongoing companion:
sh deployment/live-comparison/run-stock-soc-kali.sh '/CONFIRMED/ABSOLUTE/PATH/var/log/cowrie/cowrie.json'
```

In another Kali terminal, find the export path and verify that the companion
is producing sanitized events without printing event contents:

```sh
stock_runtime="${XDG_RUNTIME_DIR:-/tmp}/lsi-cowrie-stock-soc-$(id -u)"
printf 'Stock sanitized export: %s\n' "$stock_runtime/events.jsonl"
stat -c '%U %a %s %n' "$stock_runtime/events.jsonl"
wc -l "$stock_runtime/events.jsonl"
```

The Stock companion does not modify or read the LSI export. It needs existing
sudo authorization for Docker copy, just like the LSI snapshot worker. Its
copy retries with bounded backoff after missing files, permission failures,
or rotation. Existing `soc_live` handles file replacement, truncation, and
deduplication. If the Stock JSON log path differs, pass the confirmed path
as the script argument; never change the running container to fit this guide.

## Separate Windows retrieval and dashboard

Start the **new Stock-only** GuestControl pull in a separate PowerShell
terminal. Replace the VM name and guest path with the actual values printed
above. This reuses the existing validated, atomic transfer module but writes
only to `%LOCALAPPDATA%\lsi-cowrie-stock-soc\stock-events.jsonl`. It does not
touch the LSI `events.jsonl`, SIEM checkpoint, or database. Enter the Kali
password only at the secure prompt.

```powershell
cd 'C:\Users\NISHANTH VERMA\OneDrive\Desktop\LSI-COWRIE\LSI-Cowrie-Milestone1-Starter\LSI-Cowrie-Starter'
& "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe" list runningvms
.\deployment\live-comparison\pull-stock-windows.ps1 -VmName '<KALI_VM_NAME>' -GuestExportPath '<PRINTED_STOCK_EXPORT_PATH>' -PollSeconds 5 -TimeoutSeconds 20
```

In another PowerShell terminal, verify the **separate** Stock file and its
transfer heartbeat without printing event contents:

```powershell
$stockDir = Join-Path $env:LOCALAPPDATA 'lsi-cowrie-stock-soc'
$lsiFile = Join-Path $env:LOCALAPPDATA 'lsi-cowrie-soc\events.jsonl'
Get-Item (Join-Path $stockDir 'stock-events.jsonl'), $lsiFile | Select-Object FullName,Length,LastWriteTimeUtc
Get-Content (Join-Path $stockDir 'transfer-status.json') -Raw | ConvertFrom-Json | Select-Object state,last_success_utc,last_changed_utc,event_count,error_count,last_error_code
```

The existing Decoy Observer at `http://127.0.0.1:8767/` can remain running.
Refresh its browser tab after Streamlit reloads the edited source, then select
**Live Stock vs LSI**. If the app does not hot reload, wait for a planned
dashboard restart. To run an isolated smoke test without using port 8767:

```powershell
$env:PYTHONPATH = 'src'
$env:LSI_SIEM_SOURCE = Join-Path $env:LOCALAPPDATA 'lsi-cowrie-soc\events.jsonl'
$env:LSI_SIEM_DB = Join-Path $env:LOCALAPPDATA 'lsi-cowrie-siem\siem.sqlite3'
$env:LSI_STOCK_EVENTS_SOURCE = Join-Path $env:LOCALAPPDATA 'lsi-cowrie-stock-soc\stock-events.jsonl'
& 'C:\Users\NISHANTH VERMA\AppData\Local\Programs\Python\Python313\python.exe' -m streamlit run src/lsi_cowrie/siem_app.py --server.address 127.0.0.1 --server.port 8768
```

Only the latest 1 MiB and 50 recent rows from each file are displayed. The
reader ignores malformed, duplicate, oversized, and partial JSONL lines.
**Monitoring feed** and **SSH session** are separate indicators. `HEALTHY`
means a recent successful Windows transfer when a transfer-status file is
available; it does not mean someone is connected. Without transfer metadata,
the page uses recent local file and event timestamps. `STALE` means that
evidence is old, and `DISCONNECTED` means the file is missing or unreadable.
The page shows the last successful transfer separately from the newest
observed event. A session is `ACTIVE` only when an open event has sufficiently
recent activity and the feed is healthy. A close event makes it `CLOSED` even
if earlier open/command records appear later in the file. If an open session
has no recent activity or the feed is stale, it is `OPEN, UNVERIFIED`.
An idle but healthy feed can correctly show `NO ACTIVE SESSION`. The source
view can show recent LSI observations while the SIEM collector is behind; its
session IDs are source IDs, while SQLite uses separately aliased IDs. No
event-only view can prove that a silent SSH client remains connected forever.
`DISCONNECTED` means the configured file is missing or unreadable. An idle
but functioning sensor can therefore show `STALE`. Commands outside the
diagnostic allowlist display as **[command text omitted]**, protecting
credentials and other attacker-controlled arguments. The event file itself
remains private and may still contain usernames or addresses; never commit or
share it. The two-laptop live feed remains unverified until the operator runs
the companion, transfer, and an authorized test session.
