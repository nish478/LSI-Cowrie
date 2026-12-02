# M7.4 live SOC candidate

The existing development Cowrie container remains untouched. This monitor
runs as a separate Kali process and uses `sudo -n docker cp` to take read-only snapshots
of its JSON log into a private Kali runtime directory. It does not install a
service in Cowrie or rebuild the image. Nothing from a log becomes a shell
command. The terminal dashboard runs locally on the Blue Team's Kali VM.

## Verify the real source before starting

Cowrie 3.1.8's bundled config defaults to
`var/log/cowrie/cowrie.json` with `[output_jsonlog] enabled = true`, and its
writer emits one JSON object per line. The effective config and actual file in
the running container still need verification:

```sh
cd /media/sf_LSI-COWRIE/LSI-Cowrie-Milestone1-Starter/LSI-Cowrie-Starter
sudo docker ps --filter name='^/lsi-cowrie-demo$' --format '{{.Names}} {{.Status}} {{.Ports}}'
sudo docker exec lsi-cowrie-demo sh -c 'grep -nE "log_path|output_jsonlog|logfile" /home/cowrie/demo/etc/cowrie.cfg /home/cowrie/demo/etc/cowrie.cfg.dist 2>/dev/null || true'
sudo docker exec lsi-cowrie-demo sh -c 'ls -l /home/cowrie/demo/var/log/cowrie/cowrie.json'
```

Do not share unredacted JSON lines: authentication events may contain passwords.
If the effective path differs, update only `deployment/m74/run-soc-kali.sh`'s
source path before use. The monitor intentionally does not read `cowrie-pilot`.

## Start and verify

The Kali account `nish` cannot access `/var/run/docker.sock` directly. The
runner asks for sudo authorization once with `sudo -v`. Only the Docker copy
command uses sudo; it streams a tar archive to the unprivileged snapshot
worker, which writes the private log as `nish`. The Python SOC reader and
sanitized export also run as `nish` in the private Kali runtime directory.
The VirtualBox project share remains read-only. Neither account is added to the
Docker group, and no dashboard process runs as root. If sudo authorization
expires, the snapshot worker reports the error and retries with a bounded
backoff (1, 2, 4, 8, then 15 seconds). Stop the monitor with Ctrl+C and
restart it to renew sudo authorization in the same terminal.

In a Kali terminal on the Blue Team laptop:

```sh
sh deployment/m74/run-soc-kali.sh
```

In a second Kali terminal, verify ownership and the sanitized handoff without
printing raw authentication records:

```sh
cd /media/sf_LSI-COWRIE/LSI-Cowrie-Milestone1-Starter/LSI-Cowrie-Starter
sudo docker ps --filter name='^/lsi-cowrie-demo$' --format '{{.Names}} {{.Status}}'
soc_runtime="${XDG_RUNTIME_DIR:-/tmp}/lsi-cowrie-soc-$(id -u)"
stat -c '%U %a %n' "$soc_runtime/cowrie.json"
wc -l "$soc_runtime/cowrie.json" "$soc_runtime/events.jsonl"
```

The snapshot owner should be `nish` with mode `600`; the private exported JSONL count
should grow after new SSH activity. If the monitor prints a sudo permission
error, stop it and rerun the startup command to refresh authorization. If it
prints a missing-log error, verify the development container and configured
path. Do not change `cowrie-pilot`, its Docker permissions, or SSH ports.

It prints `reading`, event counts, active and historical sessions, login
events, recent commands, and rule findings each second. `unavailable` means
the snapshot path is missing; `stale` means it has not been refreshed for ten
seconds. The private state file stores sanitized event fields, byte offset,
and dedup hashes. It contains no password field. Stop with Ctrl-C. No network
port is opened for the dashboard.

On the authorized Red Team laptop, use the SSH endpoint and credentials
already established in M7.3. Open **one interactive SSH session**, run:

```text
whoami
uname -a
cat /proc/version
free -m
uptime
ps aux
who
exit
```

On Blue Team Kali, confirm that a new `cowrie.session.connect` appears, a
`cowrie.login.success` appears when authentication succeeds, the command
timeline grows, rule `R1` appears for the four correlated diagnostics, and
`cowrie.session.closed` removes the active session. The alert describes a
pattern; it does not assert malicious intent. Check the real JSON event IDs
and session ID against the terminal output without displaying passwords.

Restart `sh deployment/m74/run-soc-kali.sh` and confirm counts do not double.
The runner refreshes a full log snapshot each second; this simple MVP grows
more expensive as the JSON log grows. It retains sanitized event history in a
private local state file. Identical raw JSON lines are deduplicated, which can
also collapse two truly identical records. For long-term production use,
replace snapshot polling with a read-only mounted log volume and bounded
retention. Rotated historical files are not backfilled if they disappeared
before the monitor observed them.

An independent auditor report can be displayed by running the module directly
with `--audit /path/to/report.json`; if absent, the dashboard leaves auditor
outcomes empty rather than inventing one.

## Rollback

Stop the SOC terminal with Ctrl-C. To remove only this monitor's private
runtime data, inspect the path printed by `echo "${XDG_RUNTIME_DIR:-/tmp}/lsi-cowrie-soc-$(id -u)"`
and delete that directory manually. Do not stop or delete `lsi-cowrie-demo` or
`cowrie-pilot` for SOC rollback.
