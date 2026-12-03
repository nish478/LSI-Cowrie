# M7.4D: read-only share, private Kali export, Windows browser

For the repaired timed Windows guestcontrol transfer and Streamlit session
freshness checks, follow [M7.12 live sync](../../docs/M7.12-LIVE-EVENT-SYNC.md).

No Cowrie image rebuild, SSH port change, or writable VirtualBox shared folder
is needed. `run-soc-kali.sh` runs under `nish`. Its only privileged action is
`sudo -n docker cp` to read the development container's JSON log. The raw
snapshot, SOC state, and **sanitized** export are kept under a mode-700 Kali
runtime directory. The Windows host pulls only the sanitized export using
authenticated VirtualBox `guestcontrol copyfrom`. The browser API binds to
Windows `127.0.0.1:8765`; it never serves raw Cowrie logs.

## Kali: start and identify the export

In Kali terminal 1:

```sh
cd /media/sf_LSI-COWRIE/LSI-Cowrie-Milestone1-Starter/LSI-Cowrie-Starter
sh deployment/m74/run-soc-kali.sh
```

The runner prompts for sudo authorization once. It reports Docker copy errors
and retries with backoff. The SOC monitor reports export errors and retries
every 15 seconds rather than exiting. Stop and restart the runner if the sudo
ticket expires.

In Kali terminal 2, determine the **exact** source path for the Windows pull:

```sh
soc_runtime="${XDG_RUNTIME_DIR:-/tmp}/lsi-cowrie-soc-$(id -u)"
printf '%s\n' "$soc_runtime/events.jsonl"
stat -c '%U %a %n' "$soc_runtime" "$soc_runtime/events.jsonl"
wc -l "$soc_runtime/events.jsonl"
```

The directory and export should belong to `nish`; on Linux, their modes should
be 700 and 600 respectively. Do not print or transfer the raw `cowrie.json`.

## Windows ASUS host: authenticated retrieval

In Windows PowerShell, find the running VirtualBox VM's exact name:

```powershell
& "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe" list runningvms
```

Open a second VS Code PowerShell terminal at the project root. Replace
`<KALI_VM_NAME>` and `<KALI_EXPORT_PATH>` with the values observed above:

```powershell
.\deployment\m74\pull-soc-windows.ps1 -VmName '<KALI_VM_NAME>' -GuestExportPath '<KALI_EXPORT_PATH>'
```

The script prompts for the Kali account password as secure input, gives
VirtualBox a temporary ACL-restricted password file, and deletes that file on
exit. Do not put a password in a command argument. The transfer requires
working VirtualBox Guest Additions and `guestcontrol copyfrom`; neither was
exercised by Codex on Windows. It writes only
`$env:LOCALAPPDATA\lsi-cowrie-soc\events.jsonl` on the Windows host.

In a third VS Code PowerShell terminal at the project root:

```powershell
$env:PYTHONPATH = 'src'
$socDir = Join-Path $env:LOCALAPPDATA 'lsi-cowrie-soc'
$socLog = Join-Path $socDir 'events.jsonl'
$socState = Join-Path $socDir 'web-state.json'
& 'C:\Users\NISHANTH VERMA\AppData\Local\Programs\Python\Python313\python.exe' -B -m lsi_cowrie.soc_web --log $socLog --state $socState
```

Open `http://127.0.0.1:8765/` on Windows. Before the transfer succeeds, the
page shows **Disconnected / Waiting for data**. If transfers stop, it shows
**Data stream stale**. To show an actual independent auditor report, append
`--audit 'C:\path\to\actual-report.json'`; otherwise that panel stays empty.

## End-to-end check and rollback

On the authorized Red Team SSH connection, run ordinary diagnostics in one
session: `uname -a`, `cat /proc/version`, `free -m`, `uptime`, then disconnect.
Check that the browser shows the session, commands, R1 inspection finding, and
closed status. Restart the Windows API and transfer script; counts should not
double. This live test is **pending** until the user supplies actual Kali and
Windows output.

Stop the Kali monitor, Windows transfer script, and Windows API with Ctrl+C.
The existing `lsi-cowrie-demo`, `cowrie-pilot`, SSH forwarding, and historical
logs are unchanged. After reviewing runtime data, the operator may remove the
private sanitized export and Windows local state; no project-share cleanup is
required.
