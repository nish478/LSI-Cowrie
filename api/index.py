"""Vercel Python Function entry point; no Cowrie or local runtime files."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from lsi_cowrie.cloud_soc import handler  # noqa: E402
