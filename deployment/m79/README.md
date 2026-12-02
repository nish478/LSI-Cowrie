# M7.9: protected Vercel SOC dashboard preparation

## Architecture and status

Vercel serves the existing HTML/CSS/JavaScript through one Python Function in
`api/index.py`. HTTP Basic authentication with a long reader token guards the
page, assets and dashboard API. A separate bearer token guards ingestion.
`/api/health` exposes only service readiness flags. The Function uses the
existing `SOCService`, `ProbeAnalyzer`, `BruteForceDetector`, and sequential
normalization; it does **not** run Cowrie, a long-lived reader, or a process
pool. It never reads a local Kali/Windows runtime file.

The optional live path is: existing Kali `run-soc-kali.sh` → private sanitized
`events.jsonl` → `cloud_push.py` allowlist and HMAC aliases → outbound HTTPS →
Vercel Function schema validation and rate limit → Upstash Redis REST storage
→ authenticated dashboard. The uploader sends no username, raw IP, password,
token, arbitrary command string, or SSH transcript. Only 11 exact diagnostic
commands may be included. The cloud keeps at most 1,000 records for seven days,
reads at most the newest 500, and accepts at most 100 events/64 KiB per POST.
The Redis script permits 12 ingestion requests per minute and deduplicates
event IDs atomically. Source and session aliases are stable only while the
private Kali `CLOUD_SOURCE_KEY` remains the same. Rotate it to break linkage.

Cloud demo mode (`CLOUD_DEMO_MODE=1`, `CLOUD_LIVE_ENABLED=0`) uses a tiny fixed
synthetic fixture. The browser labels it **Synthetic demo data** and displays
the fixture timestamp. It is not a live sensor claim. The cloud dashboard
shows **Disconnected / Waiting for data** without a feed and **Data stream
stale** 60 seconds after the last accepted upload. The independent auditor
panel remains empty until a separately reviewed, real report path is built.
The local Windows dashboard and Kali-to-Windows transfer remain available.

## Local build and API checks

From the Git repository root in PowerShell:

```powershell
$env:PYTHONPATH = 'src'
$env:CLOUD_READER_TOKEN = Read-Host 'Enter a temporary 32+ character reader token'
$env:CLOUD_DEMO_MODE = '1'
$env:CLOUD_LIVE_ENABLED = '0'
python -B -m unittest discover -s tests -q
python -B -m lsi_cowrie.cloud_soc --port 8766
```

In another terminal, check the health route and the reader challenge:

```powershell
curl.exe -i http://127.0.0.1:8766/api/health
curl.exe -i http://127.0.0.1:8766/api/dashboard
```

The first should return 200, the second 401. Open
`http://127.0.0.1:8766/` and enter `viewer` as the user and the temporary
reader token as the password. Browser and API tests are automated; this local
command does not exercise Vercel routing or Upstash.

## Protected preview on Vercel

1. Review and push the M7.9 commit to the existing **private**
   `nish478/LSI-Cowrie` GitHub repository after the operator's review. No
   source file contains a production secret.
2. In Vercel, import `nish478/LSI-Cowrie`. Select the repository **root**
   (`LSI-Cowrie-Starter` in this checkout) as the Vercel Root Directory. The
   `vercel.json`, `api/`, `src/` and `pyproject.toml` must all be at that root.
   Use the **Other** framework preset. Leave build/output commands at default.
3. Before visiting a deployment, set Project → Settings → Deployment
   Protection to **Vercel Authentication / All Deployments** and limit access
   to approved team members. Confirm that both preview and production URLs
   require Vercel sign-in. Keep the separate app reader token enabled even
   under Vercel protection. Do not create a deployment-protection exception
   for the dashboard or use a publicly accessible production domain.
4. Add non-public environment variables for **Preview** first:

   | Variable | Preview value |
   | --- | --- |
   | `CLOUD_READER_TOKEN` | Independent random 32+ character secret for the browser Basic challenge |
   | `CLOUD_DEMO_MODE` | `1` |
   | `CLOUD_LIVE_ENABLED` | `0` |

   Do not use `NEXT_PUBLIC_` or expose secrets in the repository. Use Vercel's
   environment-variable UI. Keep production live mode disabled until the
   protected preview and access tests pass.
5. Deploy a **preview** from a reviewed branch. After Vercel sign-in, check `/api/health` (200),
   `/` without Vercel sign-in (blocked), and `/` after sign-in without the app
   reader token (401). After both challenges, the browser must show **Synthetic
   demo data**. Inspect `/api/dashboard`: `synthetic` must be `true`, and no
   real source IPs or passwords may appear. Confirm `/app.js` and `/style.css`
   load after the reader challenge. Check polling refresh every two seconds.

Vercel's [Python runtime](https://vercel.com/docs/functions/runtimes/python)
supports `BaseHTTPRequestHandler` functions. Its Functions do not provide the
durable local state required by the original monitor, so live mode uses
[external Redis storage](https://vercel.com/docs/marketplace-storage).
Consult Vercel's current [Deployment Protection](https://vercel.com/docs/deployment-protection)
settings in the account before enabling production. The September 2026
[Vercel changelog](https://vercel.com/changelog/protect-production-deployments-for-free-on-every-plan)
says All Deployments protection is available on every plan; some older docs
still describe different plan limits.

## Enable live ingestion only after preview checks

1. Provision an isolated Upstash Redis database through Vercel Marketplace.
   Set its `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` as private
   Preview environment variables. Use a region acceptable for the lab's data.
2. Generate a separate 32+ character `CLOUD_INGEST_TOKEN` and set it in the
   Vercel Preview environment. It must differ from `CLOUD_READER_TOKEN`.
   Set `CLOUD_LIVE_ENABLED=1`, `CLOUD_DEMO_MODE=0`, then redeploy the protected
   preview. Without all required values, ingestion remains disabled.
3. Because Vercel Authentication protects the preview, create a narrowly held
   [Protection Bypass for Automation](https://vercel.com/docs/deployment-protection/methods-to-bypass-deployment-protection/protection-bypass-automation)
   secret for the Kali uploader. This bypasses only Vercel's outer gate; the
   independent ingestion bearer token is still required by the app. Treat
   both as secrets and revoke them if exposed.
4. In Kali, keep `run-soc-kali.sh` running unchanged in one terminal. In a
   separate terminal, use hidden prompts and the exact protected preview URL:

   ```sh
   cd /media/sf_LSI-COWRIE/LSI-Cowrie-Milestone1-Starter/LSI-Cowrie-Starter
   umask 077
   read -r -s -p 'Ingest token: ' CLOUD_INGEST_TOKEN; printf '\n'
   read -r -s -p 'Alias key (32+ chars): ' CLOUD_SOURCE_KEY; printf '\n'
   read -r -s -p 'Vercel automation bypass: ' VERCEL_BYPASS_TOKEN; printf '\n'
   export CLOUD_INGEST_TOKEN CLOUD_SOURCE_KEY VERCEL_BYPASS_TOKEN
   export CLOUD_ENDPOINT='https://REPLACE-WITH-PROTECTED-PREVIEW.vercel.app/api/events'
   soc_runtime="${XDG_RUNTIME_DIR:-/tmp}/lsi-cowrie-soc-$(id -u)"
   PYTHONPATH=src python3 -B -m lsi_cowrie.cloud_push --export "$soc_runtime/events.jsonl" --state "$soc_runtime/cloud-push-state.json" --interval 10
   ```

   Do not use a public URL, place tokens in shell history, upload `cowrie.json`,
   or enable incoming Kali connections. The uploader operates as `nish`; it
   does not need Docker access. Stop it with Ctrl+C. If previous sanitized
   events are older than seven days, start with a fresh export after operator
   review; the server deliberately rejects old timestamps.
5. In the protected preview, verify new **aliased** activity, an actual
   `last_ingested_at`, fresh/stale transitions, and duplicate-free refreshes.
   Confirm a malformed, credential-bearing POST is rejected. Only then
   consider a similarly protected production deployment. No live feed has
   been verified by this repository preparation.

The endpoint uses an atomic Upstash Redis Lua command for per-minute rate
limiting, deduplication and append. Upstash's
[REST documentation](https://upstash.com/docs/redis/features/restapi)
explains command POSTs and notes that a pipeline is not atomic. Network
latency, Vercel limits, Redis quotas, and the browser's Basic authentication
experience still require real preview testing. The upload is intentionally
conservative; it reports only allowlisted diagnostic commands and may omit
other benign activity.
