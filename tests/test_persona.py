import copy
from dataclasses import FrozenInstanceError
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from lsi_cowrie import load_persona

CONFIG = Path(__file__).resolve().parents[1] / 'config' / 'persona.json'


class TestPersona(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(CONFIG.read_text(encoding='utf-8-sig'))

    def load(self, data):
        with patch.object(Path, 'open', return_value=io.StringIO(json.dumps(data))):
            return load_persona('in-memory.json')

    def test_default_persona_and_immutability(self):
        persona = load_persona(CONFIG)
        self.assertEqual(persona.hostname, 'svr04')
        self.assertEqual(persona.baseline_processes[0].start_offset_seconds, 0)
        self.assertIsInstance(persona.baseline_processes, tuple)
        with self.assertRaises(FrozenInstanceError):
            persona.cpu_cores = 4
        with self.assertRaises(FrozenInstanceError):
            persona.baseline_processes[0].pid = 9

    def test_missing_keys(self):
        for key in self.data:
            if key in ('distribution', 'memory_total_kib'):
                continue
            with self.subTest(key=key):
                data = copy.deepcopy(self.data)
                del data[key]
                with self.assertRaises(ValueError):
                    self.load(data)

    def test_invalid_scalar_types_and_ranges(self):
        cases = [('cpu_cores', True), ('cpu_cores', 1.5), ('cpu_cores', 0),
                 ('ram_total_kib', 0), ('swap_total_kib', -1), ('hostname', ''),
                 ('hostname', 3), ('initial_uptime_seconds', -1),
                 ('initial_uptime_seconds', '10'), ('idle_ratio', 1.01),
                 ('idle_ratio', -0.1), ('load_average', [0, 0]),
                 ('load_average', [0, -1, 0]), ('load_average', '000'),
                 ('baseline_processes', {}), ('memory_total_kib', True),
                 ('distribution', 'Other')]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                data = copy.deepcopy(self.data)
                data[key] = value
                with self.assertRaises(ValueError):
                    self.load(data)

    def test_nonfinite_numbers(self):
        for value in (float('nan'), float('inf'), -float('inf')):
            for key in ('initial_uptime_seconds', 'idle_ratio', 'cpu_cores', 'ram_total_kib', 'swap_total_kib'):
                with self.subTest(key=key, value=value):
                    data = copy.deepcopy(self.data)
                    data[key] = value
                    with self.assertRaises(ValueError):
                        self.load(data)
            data = copy.deepcopy(self.data)
            data['load_average'][1] = value
            with self.assertRaises(ValueError):
                self.load(data)
            for key in ('start_offset_seconds', 'cpu_percent', 'mem_percent', 'cpu_time_seconds'):
                data = copy.deepcopy(self.data)
                data['baseline_processes'][1][key] = value
                with self.assertRaises(ValueError):
                    self.load(data)

    def test_missing_duplicate_or_late_pid1(self):
        variants = [self.data['baseline_processes'][1:],
                    self.data['baseline_processes'] + [self.data['baseline_processes'][0]], []]
        for processes in variants:
            data = copy.deepcopy(self.data)
            data['baseline_processes'] = processes
            with self.assertRaises(ValueError):
                self.load(data)
        self.data['baseline_processes'][0]['start_offset_seconds'] = 1
        with self.assertRaises(ValueError):
            self.load(self.data)

    def test_process_offsets_and_metadata(self):
        cases = [('start_offset_seconds', -1), ('start_offset_seconds', 6300001),
                 ('pid', True), ('pid', 0), ('ppid', -1), ('user', 'two words'),
                 ('command', 'bad\ncommand'), ('tty', ''), ('stat', 'S S'),
                 ('vsz_kib', 1.5), ('rss_kib', -1), ('cpu_time_seconds', -1)]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                data = copy.deepcopy(self.data)
                data['baseline_processes'][1][key] = value
                with self.assertRaises(ValueError):
                    self.load(data)

    def test_schema_and_alias_errors(self):
        for data in ([], {'unknown': 1}):
            with self.assertRaises(ValueError):
                self.load(data)
        self.data['unexpected'] = 1
        with self.assertRaises(ValueError):
            self.load(self.data)
        del self.data['unexpected']
        del self.data['baseline_processes'][0]['tty']
        with self.assertRaises(ValueError):
            self.load(self.data)
