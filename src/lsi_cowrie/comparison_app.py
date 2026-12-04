"""Standalone read-only Streamlit presentation for imported comparison evidence."""
from __future__ import annotations

from lsi_cowrie.comparison_report import SECTIONS, import_evidence, make_comparison, render_html


def render_comparison_page(st, *, key_prefix='comparison'):
    """Render uploaded evidence in memory; no SIEM store or network access."""
    import streamlit.components.v1 as components

    if not key_prefix or not key_prefix.replace('_', '').isalnum():
        raise ValueError('key_prefix must be a simple unique widget namespace')
    st.caption('NULL-FORGERS / READ-ONLY RESEARCH EVIDENCE')
    st.title('Stock Cowrie vs LSI-Cowrie')
    st.write('Ask both decoys the same questions. Different answers are normal; contradictions within one decoy are what these checks test.')
    left, right = st.columns(2)
    with left:
        st.subheader('WITHOUT LSI — Stock Cowrie')
        stock_file = st.file_uploader('Import Stock evidence JSON', type='json', key=key_prefix + '_stock')
    with right:
        st.subheader('WITH LSI — LSI-Cowrie')
        lsi_file = st.file_uploader('Import LSI evidence JSON', type='json', key=key_prefix + '_lsi')
    if not stock_file or not lsi_file:
        st.info('Waiting for both saved SSH evidence files. No comparison result is preloaded.')
        st.stop()
    try:
        report = make_comparison(import_evidence(stock_file, expected_target='stock'),
                                 import_evidence(lsi_file, expected_target='lsi'))
    except (ValueError, TypeError, OSError):
        # Import errors can contain file details; use a fixed public explanation.
        st.error('One evidence file is invalid or does not match its column. Check the documented schema and size limit.')
        st.stop()
    st.caption('Capture provenance: Stock ' + report['stock']['provenance'] + ' · LSI ' + report['lsi']['provenance'])
    columns = st.columns(2)
    for column, key in zip(columns, ('stock', 'lsi')):
        with column:
            data = report[key]
            for title, code, purpose in SECTIONS:
                item = data['contracts'][code]
                with st.container(border=True):
                    st.write('**' + title + ' · ' + item['verdict'] + '**')
                    st.caption(purpose)
                    st.write(item['explanation'])
                    st.caption(str(len(item['evidence'])) + ' captured command reference(s)')
            st.caption('Safe extracted facts; identifiers are pseudonymized')
            st.json(data['facts'])
    st.subheader('Observed verdict differences')
    st.dataframe(report['differences'], width='stretch', hide_index=True)
    document = render_html(report)
    st.download_button('Download standalone HTML report', document, 'lsi-cowrie-comparison.html',
                       mime='text/html', key=key_prefix + '_download')
    with st.expander('Preview printable report'):
        components.html(document, height=900, scrolling=True)


def main():
    import streamlit as st

    st.set_page_config(page_title='LSI-Cowrie | Evidence Comparison', page_icon='⚖️', layout='wide')
    st.markdown('''<style>.stApp{background:radial-gradient(circle at 70% -15%,#173552,#08111d 45%);color:#e9f2f7}
    [data-testid="stFileUploader"]{background:#101d2b;border:1px solid #294252;border-radius:12px;padding:12px}
    h1,h2,h3{color:#dcf4ef}</style>''', unsafe_allow_html=True)
    render_comparison_page(st, key_prefix='standalone_comparison')


if __name__ == '__main__':
    main()
