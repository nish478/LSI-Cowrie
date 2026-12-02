"""Shared virtual state, Cowrie adapter, independent auditor and comparison API."""
from .persona import Persona, ProcessTemplate, load_persona
from .state_engine import ClockRegressionError, VirtualMachine, Process, Snapshot, MemorySnapshot
from .renderers import date_u, uptime, proc_uptime, ps_aux, audit_time_process
from .renderers import hostname, uname_a, proc_version, free_m, proc_meminfo
from .state_engine import Session
from .renderers import ps_ef, who, w
from .adapter import (CowrieAdapter, UnsupportedCommand, handle_uptime, handle_free,
                      handle_uname, handle_date, handle_ps, handle_who, handle_w, handle_proc_read)
from .auditor import SSHAuditor, ParamikoTransport, CommandResult, format_audit_report, audit_report_json
from .decoy_noise import LivingDecoyNoise

__all__ = ['Persona', 'ProcessTemplate', 'load_persona', 'ClockRegressionError',
           'VirtualMachine', 'Process', 'Snapshot', 'date_u', 'uptime',
           'proc_uptime', 'ps_aux', 'audit_time_process', 'MemorySnapshot',
           'hostname', 'uname_a', 'proc_version', 'free_m', 'proc_meminfo',
           'Session', 'ps_ef', 'who', 'w', 'CowrieAdapter', 'UnsupportedCommand',
           'handle_uptime', 'handle_free', 'handle_uname', 'handle_date',
           'handle_ps', 'handle_who', 'handle_w', 'handle_proc_read',
           'SSHAuditor', 'ParamikoTransport', 'CommandResult', 'format_audit_report', 'audit_report_json',
           'LivingDecoyNoise']

from .baseline_b import BaselineA, BaselineB
from .evaluation import run_comparison, format_comparison_report, comparison_report_json
__all__ += ["BaselineA", "BaselineB", "run_comparison", "format_comparison_report", "comparison_report_json"]
from .analyzer import ProbeAnalyzer
from .soc import SOCService, format_soc_dashboard
__all__ += ['ProbeAnalyzer', 'SOCService', 'format_soc_dashboard']
