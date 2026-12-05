# Public Streamlit Community Cloud demo

`streamlit_demo.py` is an isolated, synthetic-only presentation for judges. It
does not import the local SIEM, read files, use SSH, access Docker, connect to
Kali, or display operational logs. The existing `src/lsi_cowrie/siem_app.py`
remains the private local Decoy Observer.

## Repository and dependency configuration

- GitHub repository: `nish478/LSI-Cowrie` (currently configured as `origin`).
- Required branch after review and a **manual** push: `main`.
- Community Cloud **Main file path**: `streamlit_demo.py` at the repository root.
- Root `requirements.txt` includes `requirements-demo.txt`, which lists only
  `streamlit>=1.50,<2`. No operational packages or local database are needed.
- No secrets, environment variables, system packages, or network tunnel are
  required. Do not add lab credentials to Streamlit secrets.

Streamlit Community Cloud recognizes a root `requirements.txt` for a root
entrypoint. The repository already has `pyproject.toml`, so this one-line
requirements file makes the demo dependency choice explicit without changing
the project package or any existing application environment. See the
[official dependency rules](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/app-dependencies).

## Local check

From this project root, in a separate terminal and an available local port:

```powershell
python -m pip install -r requirements-demo.txt
python -B -m streamlit run streamlit_demo.py --server.address 127.0.0.1 --server.port 8768
```

Open `http://127.0.0.1:8768/`. This does not use the operational Decoy
Observer port `8767`. You should see the public synthetic-data notice on
every page. Check the sidebar, all three illustrative comparison cases, and
the repository link. Stop only this optional local demo with Ctrl+C.

## Deploy manually after review

1. Review the local demo commit and manually push `main` to the existing
   GitHub repository. This guide does not authorize an automatic push.
2. Sign in at [share.streamlit.io](https://share.streamlit.io) using an
   account with access to the repository. If the repo remains private,
   authorize Community Cloud's private-repository access when prompted.
3. Choose **Create app → I have an app**. Select `nish478/LSI-Cowrie`, branch
   `main`, and main file path `streamlit_demo.py`.
4. In advanced settings, choose a Python version compatible with Streamlit;
   Python 3.13 matches local verification if offered. Leave secrets blank.
5. Deploy, then check app sharing settings. A private GitHub repository can
   yield a private app by default; select public visibility deliberately for
   hackathon judges. Only the synthetic demo should be public.
6. Open the assigned `https://<assigned-subdomain>.streamlit.app/` URL in a
   separate browser session and verify all pages, the demo notice, the
   comparison selector, and that no lab data appears. Do not claim deployment
   complete until the actual assigned URL has been checked.

The [official deployment steps](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy)
explain repository, branch, entrypoint, and URL selection. The
[official sharing guide](https://docs.streamlit.io/deploy/streamlit-community-cloud/share-your-app)
explains public access for an app sourced from a private repository.

## Common failures

- **`ImportError` at `src/lsi_cowrie/demo.py:2`:** Community Cloud is
  launching the offline package demo as a script. Its relative import requires
  package execution (`python -m lsi_cowrie.demo`) and it is not a Streamlit
  entrypoint. In the Community Cloud app settings, set **Main file path** to
  `streamlit_demo.py` (repository root), save, and reboot the app. This public
  entrypoint imports only Streamlit and uses labeled synthetic data.
- **Dependency build chooses `pyproject.toml`:** Confirm the root
  `requirements.txt` and `requirements-demo.txt` were pushed to the same
  branch as `streamlit_demo.py`. Community Cloud prefers `requirements.txt`
  over `pyproject.toml` in that directory.
- **Main file not found:** The path is exactly `streamlit_demo.py`, not
  `src/lsi_cowrie/siem_app.py`.
- **Missing `streamlit`:** Confirm the app build log shows the root
  requirements file and the include line `-r requirements-demo.txt`.
- **Judges cannot open the URL:** Check the app's sharing setting; private
  repository apps are not necessarily public by default.
- **Stale UI after a change:** Confirm the intended commit reached GitHub and
  the Community Cloud build finished. This demo is not a live sensor feed.

## Security boundary and limits

The public app has fixed, invented timeline and comparison values. It makes
no measured pass-rate or honeypot-resistance claim. It cannot display current
attacker sessions, independent audit results, or operational system health.
The private lab remains separate: do not upload raw Cowrie JSON logs, SSH
recordings, passwords, keys, local SQLite files, or private evidence captures
to the public app or repository. Use it only for authorized defensive
research presentation.
