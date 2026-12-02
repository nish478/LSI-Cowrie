"""C1/C3 contracts tested through configuration, registry, and rendered output."""
import copy
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, fields, replace
from datetime import datetime, timezone
import io
import json
from pathlib import Path
from threading import Barrier
import unittest
from unittest.mock import patch

from lsi_cowrie import (MemorySnapshot, VirtualMachine, free_m, hostname, load_persona,
                        proc_meminfo, proc_version, ps_aux, uname_a)


CONFIG = Path(__file__).resolve().parents[1] / 'config' / 'persona.json'


class TestMemoryIdentity(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(CONFIG.read_text(encoding='utf-8-sig'))
        self.persona = load_persona(CONFIG)
        self.tick = 100.0
        self.anchor = datetime(2026, 11, 28, 14, 22, tzinfo=timezone.utc).timestamp()
        self.vm = self.machine(self.persona)

    def machine(self, persona):
        return VirtualMachine.from_persona(persona, wall_now=self.anchor,
                                           monotonic_fn=lambda: self.tick)

    def load(self, data):
        with patch.object(Path, 'open', return_value=io.StringIO(json.dumps(data))):
            return load_persona('in-memory.json')

    def parse_meminfo(self, snapshot):
        result = {}
        for line in proc_meminfo(snapshot).splitlines():
            key, value, unit = line.split()
            self.assertEqual(unit, 'kB')
            self.assertNotIn(key[:-1], result)
            result[key[:-1]] = int(value)
        return result

    def assert_memory_contract(self, snapshot):
        m = snapshot.memory
        info = self.parse_meminfo(snapshot)
        expected = {'MemTotal': m.total_kib, 'MemFree': m.free_kib,
                    'MemAvailable': m.available_kib, 'Buffers': m.buffers_kib,
                    'Cached': m.cached_kib, 'Shmem': m.shared_kib,
                    'SReclaimable': m.sreclaimable_kib, 'SwapTotal': m.swap_total_kib,
                    'SwapFree': m.swap_free_kib, 'AnonPages': m.process_rss_kib}
        for key, value in expected.items():
            self.assertEqual(info[key], value, key)
        self.assertTrue(all(value >= 0 for value in info.values()))
        self.assertEqual(info['MemTotal'], m.used_kib + info['MemFree'] + info['Buffers']
                         + info['Cached'] + info['SReclaimable'])
        self.assertLessEqual(info['MemFree'], info['MemAvailable'])
        self.assertLessEqual(info['MemAvailable'], info['MemTotal'] - m.used_kib)
        self.assertEqual(info['SwapTotal'], info['SwapFree'] + m.swap_used_kib)
        self.assertEqual(info['Slab'], info['SReclaimable'] + info['SUnreclaim'])
        self.assertEqual(info['KReclaimable'], info['SReclaimable'])
        self.assertLessEqual(info['Active'] + info['Inactive'] + info['Slab'],
                             info['MemTotal'] - info['MemFree'])
        for key in ('SwapCached', 'Dirty', 'Writeback', 'Mapped'):
            self.assertEqual(info[key], 0)
        rows = free_m(snapshot).splitlines()
        self.assertEqual(rows[0].split(), ['total', 'used', 'free', 'shared', 'buff/cache', 'available'])
        self.assertEqual(rows[1].split()[0], 'Mem:')
        self.assertEqual(rows[2].split()[0], 'Swap:')
        mem = list(map(int, rows[1].split()[1:]))
        swap = list(map(int, rows[2].split()[1:]))
        used_from_proc = info['MemTotal'] - info['MemFree'] - info['Buffers'] - info['Cached'] - info['SReclaimable']
        kib = (info['MemTotal'], used_from_proc, info['MemFree'], info['Shmem'],
               info['Buffers'] + info['Cached'] + info['SReclaimable'], info['MemAvailable'])
        self.assertEqual(mem, [value // 1024 for value in kib])
        self.assertEqual(swap, [info['SwapTotal'] // 1024,
                                (info['SwapTotal'] - info['SwapFree']) // 1024, info['SwapFree'] // 1024])
        self.assertLessEqual(abs(mem[0] - (mem[1] + mem[2] + mem[4])), 2)
        self.assertLessEqual(mem[2], mem[5])
        self.assertLessEqual(mem[5], mem[0] - mem[1] + 1)
        self.assertLessEqual(abs(swap[0] - swap[1] - swap[2]), 1)

    def test_default_profile_resolves_pilot_mismatch(self):
        s = self.vm.snapshot()
        self.assertEqual(s.memory.total_kib, 3959 * 1024)
        self.assertEqual(s.memory.used_kib, 752 * 1024)
        self.assertEqual(s.memory.free_kib, 974 * 1024)
        self.assertEqual(s.memory.buff_cache_kib, 2233 * 1024)
        self.assertEqual(s.memory.used_kib, self.persona.ram_base_used_kib
                         + sum(p.rss_kib for p in s.processes))
        self.assert_memory_contract(s)

    def test_identity_uses_snapshot_and_optional_operating_system(self):
        self.assertEqual(self.persona.operating_system, 'GNU/Linux')
        data = copy.deepcopy(self.data)
        data['operating_system'] = 'GNU/Linux'
        self.assertEqual(self.load(data).operating_system, 'GNU/Linux')
        persona = replace(self.persona, hostname='lab02', distro='Example Linux',
                          kernel_release='6.1.0-lab', kernel_version='#2 SMP lab-build',
                          architecture='aarch64')
        s = self.machine(persona).snapshot()
        self.assertEqual(hostname(s), 'lab02\n')
        self.assertEqual(uname_a(s), 'Linux lab02 6.1.0-lab #2 SMP lab-build aarch64 GNU/Linux\n')
        self.assertTrue(proc_version(s).startswith('Linux version 6.1.0-lab '))
        for value in (s.hostname, s.kernel_release, s.kernel_version):
            self.assertIn(value, uname_a(s))
            self.assertIn(value, proc_version(s))
        self.assertIn(s.distro, proc_version(s))
        for value in ('', 1, None, 'bad\nidentity'):
            data['operating_system'] = value
            with self.assertRaises(ValueError):
                self.load(data)
        for key in ('hostname', 'kernel_release', 'architecture', 'operating_system'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                replace(self.persona, **{key: 'two tokens'})

    def test_all_memory_configuration_values_require_nonnegative_integers(self):
        keys = [name for name in self.data if name.endswith('_kib')]
        for key in keys:
            for value in (True, False, 0.5, 1.0, '1024', -1, None, float('nan'), float('inf')):
                with self.subTest(key=key, value=value):
                    data = copy.deepcopy(self.data)
                    data[key] = value
                    with self.assertRaises(ValueError):
                        self.load(data)

    def test_overallocated_baselines_are_rejected(self):
        for key in ('ram_base_used_kib', 'ram_buffers_kib', 'ram_cached_kib', 'ram_sreclaimable_kib'):
            data = copy.deepcopy(self.data)
            data[key] = data['ram_total_kib']
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.load(data)
        data = copy.deepcopy(self.data)
        data['baseline_processes'][0]['rss_kib'] = data['ram_total_kib']
        with self.assertRaises(ValueError):
            self.load(data)
        with self.assertRaises(ValueError):
            replace(self.persona, ram_base_used_kib=self.persona.ram_total_kib)

    def test_shared_memory_is_a_cache_subset(self):
        with self.assertRaises(ValueError):
            replace(self.persona, ram_shared_kib=self.persona.ram_cached_kib + 1)
        persona = replace(self.persona, ram_shared_kib=self.persona.ram_cached_kib)
        s = self.machine(persona).snapshot()
        self.assertEqual(s.memory.available_kib,
                         s.memory.free_kib + s.memory.buffers_kib + s.memory.sreclaimable_kib)
        self.assert_memory_contract(s)

    def test_disabled_partial_and_full_swap(self):
        for total, used in ((0, 0), (1024, 1024), (1027, 513), (1048576, 0)):
            with self.subTest(total=total, used=used):
                data = copy.deepcopy(self.data)
                data.update(swap_total_kib=total, swap_used_kib=used)
                s = self.machine(self.load(data)).snapshot()
                self.assertEqual(s.memory.swap_free_kib, total - used)
                self.assert_memory_contract(s)
        with self.assertRaises(ValueError):
            replace(self.persona, swap_used_kib=self.persona.swap_total_kib + 1)

    def test_twenty_mib_spawn_and_removal_restore_exact_memory(self):
        baseline = self.vm.snapshot()
        self.tick += 15
        self.vm.add_process(1200, 'root', 'worker', rss_kib=20480, vsz_kib=32768)
        spawned = self.vm.snapshot()
        self.assertEqual(spawned.memory.used_kib - baseline.memory.used_kib, 20480)
        self.assertEqual(baseline.memory.free_kib - spawned.memory.free_kib, 20480)
        self.assertEqual(baseline.memory.available_kib - spawned.memory.available_kib, 20480)
        self.assertEqual(spawned.memory.buff_cache_kib, baseline.memory.buff_cache_kib)
        self.assert_memory_contract(spawned)
        self.vm.remove_process(1200)
        restored = self.vm.snapshot()
        self.assertEqual(restored.memory, baseline.memory)
        self.assertEqual(restored.processes, baseline.processes)
        self.assert_memory_contract(restored)

    def test_oom_rejection_is_atomic_and_pid_remains_reusable(self):
        before = self.vm.snapshot()
        last_tick = self.vm._last_monotonic
        self.tick += 1
        with self.assertRaisesRegex(ValueError, 'free RAM'):
            self.vm.add_process(1200, 'root', 'too-large', rss_kib=before.memory.free_kib + 1)
        self.assertEqual(self.vm._last_monotonic, last_tick)
        after = self.vm.snapshot()
        self.assertEqual(after.memory, before.memory)
        self.assertEqual(after.processes, before.processes)
        self.vm.add_process(1200, 'root', 'fits', rss_kib=20480)
        self.assertEqual(self.vm.snapshot().memory.used_kib, before.memory.used_kib + 20480)

    def test_exact_capacity_and_zero_rss(self):
        before = self.vm.snapshot()
        self.vm.add_process(1200, 'root', 'fills-ram', rss_kib=before.memory.free_kib)
        full = self.vm.snapshot()
        self.assertEqual(full.memory.free_kib, 0)
        with self.assertRaises(ValueError):
            self.vm.add_process(1201, 'root', 'one-more', rss_kib=1)
        self.vm.add_process(1201, 'root', 'no-rss', rss_kib=0)
        self.assertEqual(self.vm.snapshot().memory, full.memory)
        self.assert_memory_contract(full)
        self.vm.remove_process(1200)
        self.assertEqual(self.vm.snapshot().memory, before.memory)

    def test_mem_percent_derived_from_rss_for_baseline_and_dynamic_processes(self):
        p = self.vm.add_process(1200, 'root', 'worker', rss_kib=20480, mem_percent=99)
        self.assertAlmostEqual(p.mem_percent, 100 * 20480 / self.persona.ram_total_kib)
        s = self.vm.snapshot()
        for p, row in zip(s.processes, ps_aux(s).splitlines()[1:]):
            expected = 100 * p.rss_kib / s.memory.total_kib
            self.assertAlmostEqual(p.mem_percent, expected)
            self.assertEqual(row.split(maxsplit=10)[3], f'{expected:.1f}')

    def test_fractional_mib_rounding_across_memory_and_swap_columns(self):
        persona = replace(self.persona, ram_base_used_kib=self.persona.ram_base_used_kib + 3,
                          ram_buffers_kib=self.persona.ram_buffers_kib + 5,
                          ram_cached_kib=self.persona.ram_cached_kib + 9,
                          ram_sreclaimable_kib=self.persona.ram_sreclaimable_kib + 11,
                          swap_total_kib=1048579, swap_used_kib=513)
        vm = self.machine(persona)
        for rss in (0, 1, 1023, 1024, 1025, 20479, 20480):
            with self.subTest(rss=rss):
                vm.add_process(1200, 'root', 'worker', rss_kib=rss)
                self.assert_memory_contract(vm.snapshot())
                vm.remove_process(1200)

    def test_baseline_process_removal_releases_rss(self):
        before = self.vm.snapshot()
        rss = next(p.rss_kib for p in before.processes if p.pid == 550)
        self.vm.remove_process(550)
        after = self.vm.snapshot()
        self.assertEqual(before.memory.used_kib - after.memory.used_kib, rss)
        self.assertEqual(after.memory.free_kib - before.memory.free_kib, rss)
        self.assert_memory_contract(after)
        with self.assertRaises(ValueError):
            self.vm.remove_process(1)
        with self.assertRaises(KeyError):
            self.vm.remove_process(550)
        self.assertEqual(self.vm.snapshot(), after)

    def test_immutable_memory_and_pure_renderers(self):
        before = self.vm.snapshot()
        renderers = (hostname, uname_a, proc_version, free_m, proc_meminfo, ps_aux)
        output = tuple(render(before) for render in renderers)
        with self.assertRaises(FrozenInstanceError):
            before.memory.free_kib = 0
        self.vm.add_process(1200, 'root', 'worker', rss_kib=20480)
        self.tick += 15
        self.assertEqual(output, tuple(render(before) for render in renderers))

    def test_memory_snapshot_rejects_inconsistent_accounting(self):
        memory = self.vm.snapshot().memory
        for item in fields(memory):
            with self.subTest(field=item.name), self.assertRaises(ValueError):
                replace(memory, **{item.name: True})
        for changes in ({'total_kib': 0}, {'free_kib': -1}, {'used_kib': memory.used_kib + 1},
                        {'available_kib': memory.free_kib - 1},
                        {'available_kib': memory.total_kib + 1},
                        {'swap_free_kib': memory.swap_total_kib + 1},
                        {'shared_kib': memory.cached_kib + 1},
                        {'process_rss_kib': memory.used_kib + 1}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(memory, **changes)
        self.assertIsInstance(MemorySnapshot(), MemorySnapshot)

    def test_concurrent_allocations_cannot_overcommit_ram(self):
        before = self.vm.snapshot()
        rss = before.memory.free_kib // 2 + 1
        barrier = Barrier(2)

        def allocate(pid):
            barrier.wait(timeout=5)
            try:
                self.vm.add_process(pid, 'root', 'worker', rss_kib=rss)
                return True
            except ValueError:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(allocate, (1200, 1201)))
        self.assertEqual(sum(results), 1)
        after = self.vm.snapshot()
        self.assertEqual(after.memory.used_kib - before.memory.used_kib, rss)
        self.assert_memory_contract(after)

    def test_legacy_constructor_has_coherent_memory(self):
        vm = VirtualMachine(wall_now=lambda: datetime(2026, 11, 28, tzinfo=timezone.utc),
                            monotonic_now=lambda: 0)
        vm.add_process(1200, 'root', 'worker', rss_kib=20480)
        self.assert_memory_contract(vm.snapshot())


if __name__ == '__main__':
    unittest.main()
