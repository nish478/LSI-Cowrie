"""Public, synthetic-only LSI-Cowrie showcase. No operational imports or I/O."""
from __future__ import annotations

import streamlit as st


NOTICE = ('This is a public demonstration using synthetic data. The operational '
          'LSI-Cowrie honeypot and SOC environment run separately in an isolated lab.')

STYLE = """<style>
  .stApp {background:radial-gradient(circle at 80% -15%,#173752 0,transparent 35%),#08111d;
          color:#e7f1f6}
  [data-testid="stSidebar"] {background:#101d2b;border-right:1px solid #284456}
  [data-testid="stMetric"] {background:#102235;border:1px solid #315266;border-radius:14px;
          padding:14px}
  h1,h2,h3 {color:#dcf8f4}
  .hero {padding:2rem;border:1px solid #31566c;border-radius:18px;
          background:linear-gradient(120deg,#102638,#0b1724);margin-bottom:1.2rem}
  .eyebrow {color:#77d9e3;letter-spacing:.16em;font-size:.75rem;font-weight:700}
  .hero h1 {margin:.4rem 0;color:#e2fbf6;font-size:2.5rem}
  .hero p {color:#abc2ce;font-size:1.08rem;max-width:58rem}
  .notice {background:#153142;border-left:4px solid #5dd9d0;padding:.8rem 1rem;
           border-radius:8px;margin:.6rem 0 1.4rem;color:#d5f2ee}
  .flow {display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin:1rem 0}
  .flow span {padding:.7rem .9rem;border:1px solid #386275;border-radius:9px;
              background:#14283a;color:#d5f2ee}
  .flow b {color:#6bd4dc}
</style>"""

NAV = ('Project Overview', 'Decoy Observer', 'Stock Cowrie vs LSI-Cowrie',
       'Living System Identity Engine', 'LDNE', 'Architecture', 'About the Team')

TIMELINE = [
    {'Demo time': '12:00:00', 'Source': 'Synthetic LSI sensor', 'Session': 'demo-01',
     'Event': 'SSH session opened'},
    {'Demo time': '12:00:04', 'Source': 'Synthetic LSI sensor', 'Session': 'demo-01',
     'Event': 'uname -a entered'},
    {'Demo time': '12:00:09', 'Source': 'Synthetic LSI sensor', 'Session': 'demo-01',
     'Event': 'uptime entered'},
    {'Demo time': '12:00:14', 'Source': 'Synthetic LSI sensor', 'Session': 'demo-01',
     'Event': 'free -m entered'},
    {'Demo time': '12:01:02', 'Source': 'Synthetic LSI sensor', 'Session': 'demo-01',
     'Event': 'SSH session closed'},
]

CASES = {
    'Uptime and clock': {
        'question': 'Do date, uptime, and /proc/uptime describe one plausible clock?',
        'stock': [('date -u', '12:00:00 UTC'), ('uptime', 'up 1 day, 02:00'),
                  ('cat /proc/uptime', '39000.00 20000.00')],
        'lsi': [('date -u', '12:00:00 UTC'), ('uptime', 'up 1 day, 02:00'),
                ('cat /proc/uptime', '93600.00 50000.00')],
        'explanation': 'In this invented example, Stock uptime disagrees with /proc; LSI values agree. Real targets require independent SSH captures.'},
    'Processes and sessions': {
        'question': 'Do who, w, and the process list describe a plausible login session?',
        'stock': [('who', 'demo-user pts/0'), ('w', '1 user'),
                  ('ps aux', 'No matching shell in this invented excerpt')],
        'lsi': [('who', 'demo-user pts/0'), ('w', '1 user'),
                ('ps aux', 'demo-user 4242 pts/0 bash')],
        'explanation': 'The synthetic LSI column illustrates one session registry feeding all three views.'},
    'CPU and memory': {
        'question': 'Can process resource fields and memory summaries be read together?',
        'stock': [('free -m', 'Mem: 4096 1024 2048 0 1024 3072'),
                  ('ps aux', 'Illustrative process RSS: 256 MiB')],
        'lsi': [('free -m', 'Mem: 4096 1024 2048 0 1024 3072'),
                ('ps aux', 'Illustrative process RSS: 256 MiB')],
        'explanation': 'These invented values illustrate the question; matching figures alone do not establish consistency.'},
}


def banner(section):
    st.markdown(STYLE, unsafe_allow_html=True)
    st.markdown('<div class="hero"><div class="eyebrow">NULL-FORGERS · CYBERSECURITY RESEARCH</div>'
                '<h1>LSI-Cowrie | Living System Identity</h1>'
                '<p>A coherent virtual system behind a defensive SSH decoy.</p></div>',
                unsafe_allow_html=True)
    st.markdown('<div class="notice">' + NOTICE + '</div>', unsafe_allow_html=True)
    st.caption('PUBLIC DEMO  ·  SYNTHETIC DATA  ·  ' + section.upper())


def overview():
    st.header('Project Overview')
    st.write('An SSH honeypot is a decoy service used to observe interactions with a system that has no legitimate production role. Cowrie records SSH sessions and commands in a simulated shell.')
    st.write('Independent command responses can contradict one another: an uptime may disagree with /proc, or a logged-in terminal may lack a matching process. LSI-Cowrie uses a shared virtual state for identity, clock, memory, processes, and sessions, then renders related command outputs from that state.')
    st.info('LSI is a rule-based system-state simulation. This demo makes no machine-learning or measured-performance claim.')
    columns = st.columns(3)
    for column, title, body in zip(columns,
        ('One virtual identity', 'Cross-command checks', 'Observed SOC events'),
        ('Hostname and kernel details come from one persona.',
         'C1–C6 auditing compares independent SSH responses.',
         'The operational dashboard consumes sanitized Cowrie logs in the isolated lab.')):
        with column:
            st.subheader(title)
            st.write(body)


def observer():
    st.header('Decoy Observer · synthetic walkthrough')
    st.caption('All counts and rows below are fixed teaching fixtures. No live feed is connected.')
    for column, label, value in zip(st.columns(4),
                                    ('Data source', 'Sessions in fixture', 'Commands in fixture', 'Probe finding'),
                                    ('DEMO', '1 completed', '3', '1 illustrative pattern')):
        column.metric(label, value)
    st.subheader('Event timeline')
    st.dataframe(TIMELINE, hide_index=True, width='stretch')
    left, right = st.columns(2)
    with left:
        st.subheader('Session monitoring')
        st.write('`demo-01` opened at demo time 12:00:00 and closed at 12:01:02.')
        st.write('System health: **DEMO / no sensor connection**')
    with right:
        st.subheader('Illustrative indicator')
        st.write('A short sequence of identity, uptime, and memory checks could match a deterministic inspection rule. A rule match describes a pattern, not intent.')


def comparison():
    st.header('Stock Cowrie vs LSI-Cowrie')
    st.warning('Illustrative example only. These are invented teaching cases, not measured Stock or LSI SSH results or success rates.')
    selected = st.selectbox('Choose a consistency question', tuple(CASES), key='demo_case')
    case = CASES[selected]
    st.write(case['question'])
    for column, title, rows in zip(st.columns(2),
                                   ('WITHOUT LSI · illustrative Stock', 'WITH LSI · illustrative shared state'),
                                   (case['stock'], case['lsi'])):
        with column:
            st.subheader(title)
            st.table([{'Diagnostic': command, 'Illustrative response': response} for command, response in rows])
    st.info(case['explanation'])
    st.caption('The separate local comparison tool can evaluate real, independently captured SSH evidence. This public demo does not import or display it.')


def engine():
    st.header('Living System Identity Engine')
    st.write('The virtual machine owns one persona and state snapshot. Command renderers read that snapshot so related answers share the same underlying assumptions.')
    st.markdown('<div class="flow"><span>Virtual identity</span><b>→</b><span>Clock and uptime</span><b>→</b><span>Processes and sessions</span><b>→</b><span>Memory and CPU model</span><b>→</b><span>Command renderers</span></div>', unsafe_allow_html=True)
    st.write('Session open and close events update the virtual registry; time advances through a shared clock. Resource figures describe simulated state rather than the host computer.')
    with st.expander('What the independent auditor checks'):
        st.write('C1 identity · C2 time · C3 memory · C4 processes · C5 sessions · C6 repeated observations. A contract can PASS, FAIL, or be INCONCLUSIVE when evidence is insufficient.')


def ldne():
    st.header('LDNE · Living Decoy Noise Engine')
    st.write('LDNE is an experimental rule-based overlay for virtual background activity, such as a simulated time service or maintenance task. It does not execute those workloads on the host.')
    st.info('LDNE is off by default. This public visualization does not show an enabled or measured live LDNE deployment.')


def architecture():
    st.header('Conceptual architecture')
    st.markdown('<div class="flow"><span>Red Team SSH client</span><b>→</b><span>Cowrie honeypot</span><b>→</b><span>LSI state engine</span><b>→</b><span>Event logging</span><b>→</b><span>SOC monitoring</span><b>→</b><span>Decoy Observer</span></div>', unsafe_allow_html=True)
    st.write('The operational pipeline runs in an isolated lab. This public app is a standalone visualization with no honeypot, log, SSH, database, or network-tunnel connection.')


def about():
    st.header('About the Team')
    st.write('**Team:** NULL-FORGERS  ·  **Project:** LSI-Cowrie  ·  **Track:** Cybersecurity')
    st.link_button('View source repository', 'https://github.com/nish478/LSI-Cowrie')
    st.caption('Authorized defensive research and education only.')


def main():
    st.set_page_config(page_title='LSI-Cowrie | Living System Identity', page_icon='🛡️', layout='wide',
                       initial_sidebar_state='expanded')
    st.sidebar.markdown('### NULL-FORGERS')
    st.sidebar.caption('LSI-COWRIE / PUBLIC DEMO')
    page = st.sidebar.radio('Explore', NAV, key='demo_navigation')
    st.sidebar.info('Synthetic demonstration only. No live honeypot connection.')
    banner(page)
    pages = dict(zip(NAV, (overview, observer, comparison, engine, ldne, architecture, about)))
    pages[page]()


if __name__ == '__main__':
    main()
