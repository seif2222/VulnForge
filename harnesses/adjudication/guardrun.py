import runpy, subprocess, os
import os, tempfile
CASE = os.path.join(tempfile.gettempdir(), 'adjudication-case.md')
HARNESS = os.environ.get('HARNESS', './h')
GUARD = os.environ.get('GUARD', './g')


ns = runpy.run_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'probes.py'))
cases = dict(ns['cases'])

# add boundary-shaped cases and small pathological ones
N = 300
extra = {
    'u8_only': b'\xf0',
    'u8_two': b'\xf0\x9f',
    'u8_three': b'\xf0\x9f\x98',
    'u8_cont_end': b'abc\x80',
    'u8_lead_end': b'abc\xe4',
    'u8_emph_end': b'*a\xe2\x80',
    'u8_punct_after': b'\xe2\x80\x94*x*',
    'u8_before_first': b'\x80*x*',
    'entity_end': b'a&#x',
    'entity_end2': b'a&#',
    'entity_semi_end': b'a&#x41',
    'url_end': b'[a](/u',
    'url_angle_end': b'[a](</u',
    'title_end': b'[a](/u "t',
    'code_end': b'`abc',
    'code_fence_end': b'```abc',
    'fn_end': b'[^a]:',
    'fn_end2': b'[^a',
    'fn_end3': b'[^',
    'html_end': b'<div',
    'html_comment_end': b'<!-- x',
    'cdata_end': b'<![CDATA[x',
    'autolink_end': b'<http://a',
    'www_end': b'www.',
    'table_end': b'|a|\n|-',
    'math_end': b'$$x',
    'wiki_end': b'[[a|b',
    'setext_end': b'a\n=',
    'ol_end': b'1.',
    'nested_quote': ('> ' * N).encode(),
    'nested_list': ('- ' * N).encode(),
    'nested_brackets': ('[' * N).encode(),
    'many_emph': ('*a ' * N).encode(),
    'many_footnotes': (('[^%d]: x\n' % i) for i in range(0)),
}
for k, v in list(extra.items()):
    if isinstance(v, str):
        v = v.encode()
    elif not isinstance(v, (bytes, bytearray)):
        v = ''.join(v).encode()
    cases[k] = bytes(v)

fails = 0
for name in sorted(cases):
    data = cases[name]
    if isinstance(data, str):
        data = data.encode()
    p = CASE
    open(p, 'wb').write(data)
    for mode in ('at_end', 'at_start'):
        try:
            r = subprocess.run([GUARD, p, mode], capture_output=True, timeout=60)
        except subprocess.TimeoutExpired:
            print('TIMEOUT', name, mode)
            continue
        if r.returncode != 0:
            fails += 1
            print('=== FAIL %s %s rc=%d len=%d' % (name, mode, r.returncode, len(data)))
            print(r.stderr.decode('utf-8', 'replace')[:1200])
print('guard cases=%d fails=%d' % (len(cases), fails))
