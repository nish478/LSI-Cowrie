"""Comparison page reuse, upload isolation and unified navigation regression."""
from __future__ import annotations

import ast
from io import BytesIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lsi_cowrie.comparison_app import render_comparison_page
from lsi_cowrie.siem.storage import SIEMStore


class Stopped(Exception):
    pass


class FakeStreamlit:
    def __init__(self, uploads=None):
        self.uploads = uploads or {}
        self.keys = []
        self.download = None
        self.messages = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def columns(self, count):
        return [self] * count

    def container(self, **kwargs):
        return self

    def expander(self, *args, **kwargs):
        return self

    def file_uploader(self, label, *, type, key):
        self.keys.append(key)
        return BytesIO(self.uploads[key]) if key in self.uploads else None

    def download_button(self, label, data, file_name, *, mime, key):
        self.keys.append(key)
        self.download = data

    def stop(self):
        raise Stopped()

    def info(self, value):
        self.messages.append(('info', value))

    def error(self, value):
        self.messages.append(('error', value))

    def __getattr__(self, name):
        if name in {'caption', 'title', 'write', 'subheader', 'json', 'dataframe'}:
            return lambda *args, **kwargs: None
        raise AttributeError(name)


def small_fixture(target):
    return json.dumps({'schema_version': 1, 'provenance': 'synthetic_fixture',
                       'target': target, 'captured_at': '2026-12-04T12:00:00Z',
                       'software_version': 'Cowrie-3.1.8-fixture', 'samples': []}).encode()


class TestComparisonIntegration(unittest.TestCase):
    def test_navigation_keeps_observer_monitoring_and_research(self):
        app = (Path(__file__).resolve().parents[1] / 'src' / 'lsi_cowrie' / 'siem_app.py').read_text(encoding='utf-8')
        ast.parse(app)
        for name in ('Decoy Observer', 'Live Sessions', 'Event Explorer',
                     'C1–C6 Research Analytics', 'Stock vs LSI Comparison'):
            self.assertIn("title='" + name + "'", app)
        self.assertIn("st.Page(decoy_observer, title='Decoy Observer', default=True)", app)
        self.assertIn("render_comparison_page(st, key_prefix='decoy_comparison')", app)

    def test_empty_page_has_no_claimed_results(self):
        page = FakeStreamlit()
        with self.assertRaises(Stopped):
            render_comparison_page(page, key_prefix='decoy_comparison')
        self.assertIsNone(page.download)
        self.assertIn(('info', 'Waiting for both saved SSH evidence files. No comparison result is preloaded.'),
                      page.messages)
        self.assertEqual(page.keys, ['decoy_comparison_stock', 'decoy_comparison_lsi'])

    def test_malformed_upload_stops_without_leaking_payload(self):
        page = FakeStreamlit({'decoy_comparison_stock': b'{secret-value',
                             'decoy_comparison_lsi': small_fixture('lsi')})
        with self.assertRaises(Stopped):
            render_comparison_page(page, key_prefix='decoy_comparison')
        self.assertEqual(page.messages[0][0], 'error')
        self.assertNotIn('secret-value', str(page.messages))
        self.assertIsNone(page.download)

    def test_valid_upload_exports_escaped_html_without_sqlite_write(self):
        with tempfile.TemporaryDirectory() as directory:
            database = SIEMStore(Path(directory) / 'siem.sqlite3')
            before = database.path.read_bytes()
            page = FakeStreamlit({'decoy_comparison_stock': small_fixture('stock'),
                                 'decoy_comparison_lsi': small_fixture('lsi')})
            with patch('streamlit.components.v1.html'):
                render_comparison_page(page, key_prefix='decoy_comparison')
            self.assertEqual(database.path.read_bytes(), before)
            self.assertIn('WITHOUT LSI', page.download)
            self.assertIn('NOT TESTED', page.download)
            self.assertNotIn('<script>alert(', page.download)
            self.assertEqual(len(page.keys), len(set(page.keys)))
            self.assertIn('decoy_comparison_download', page.keys)

    def test_standalone_uses_separate_widget_namespace(self):
        source = (Path(__file__).resolve().parents[1] / 'src' / 'lsi_cowrie' / 'comparison_app.py').read_text(encoding='utf-8')
        self.assertIn("render_comparison_page(st, key_prefix='standalone_comparison')", source)
        with self.assertRaises(ValueError):
            render_comparison_page(FakeStreamlit(), key_prefix='bad prefix')


if __name__ == '__main__':
    unittest.main()
