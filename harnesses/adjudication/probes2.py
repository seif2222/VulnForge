import subprocess
import os, tempfile
CASE = os.path.join(tempfile.gettempdir(), 'adjudication-case.md')
HARNESS = os.environ.get('HARNESS', './h')
GUARD = os.environ.get('GUARD', './g')


cases = {
    'nul_text': b'a\x00*b*\x00c',
    'nul_footnote': b'[^a]: x\x00y\n\nref[^a]\n',
    'nul_entity': b'&#\x00x41;',
    'nul_url': b'[a](/u\x00v)',
    'nul_table': b'|a\x00|b|\n|-|-|\n',
    'nul_start': b'\x00\x00\x00',
    'bom': b'\xef\xbb\xbf# h\n',
    'bom_only': b'\xef\xbb\xbf',
    'bom_partial': b'\xef\xbb',
    'crlf_fn': b'[^a]: l1\r\nl2\r\n\r\nref[^a]\r\n',
    'cr_fn': b'[^a]: l1\rl2\r\rref[^a]\r',
    'crlf_table': b'|a|b|\r\n|-|-|\r\n|c|d|\r\n',
    'tabs_deep': b'\t' * 200 + b'x\n',
    'tabs_list': b'- \tx\n\t- y\n',
    'mixed_nul_cr': b'a\x00\r\nb\x00\r\n\r\n[^a]:\x00\n',
    'long_line_no_nl': b'a' * 4000,
    'entity_at_eof': b'&#x41',
    'fn_ref_at_eof': b'x[^a',
    'math_at_eof': b'$x',
    'wiki_at_eof': b'[[a',
}

fails = 0
for name in sorted(cases):
    data = cases[name]
    p = CASE
    open(p, 'wb').write(data)
    for cmd in ([HARNESS, p], [GUARD, p, 'at_end'], [GUARD, p, 'at_start']):
        r = subprocess.run(cmd, capture_output=True, timeout=60,
                           env={'ASAN_OPTIONS': 'detect_leaks=0', 'PATH': '/usr/bin:/bin'})
        if r.returncode != 0:
            fails += 1
            print('=== FAIL', name, cmd[0], cmd[-1], 'rc=', r.returncode)
            print(r.stderr.decode('utf-8', 'replace')[:1200])
print('probes2 cases=%d fails=%d' % (len(cases), fails))
