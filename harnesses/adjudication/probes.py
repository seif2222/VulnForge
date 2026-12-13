import subprocess
import os, tempfile
CASE = os.path.join(tempfile.gettempdir(), 'adjudication-case.md')
HARNESS = os.environ.get('HARNESS', './h')
GUARD = os.environ.get('GUARD', './g')


cases = {}
def add(name, data):
    if isinstance(data, str):
        data = data.encode()
    cases[name] = data

# render_entity
add('ent_long_dec', '&#' + '9'*200 + ';')
add('ent_long_hex', '&#x' + 'f'*200 + ';')
add('ent_empty', '&#; &#x; &; &&; &#x0; &#0;')
add('ent_max', '&#x10FFFF; &#x110000; &#xD800; &#xDFFF; &#xFFFFFFFF; &#9999999999;')
add('ent_in_title', '[a](/u "&#x' + 'f'*50 + ';")')
add('ent_in_alt', '![a&#99999999;](b)')
add('ent_in_code', '`&#x41;` ``&#' + '1'*40 + ';``')
add('ent_named', '&nbsp;&amp;&copy;&notreal;&CounterClockwiseContourIntegral;')

# render_url_escaped
allbytes = bytes(range(1, 256))
add('url_allbytes', b'[a](' + allbytes + b')')
add('url_allbytes_title', b'[a](u "' + allbytes + b'")')
add('url_autolink', b'<http://a/' + allbytes + b'>')
add('url_wiki', b'[[a|' + allbytes + b']]')
add('url_img', b'![a](' + allbytes + b')')
add('url_angle', b'[a](<' + allbytes + b'>)')

# utf8 decoding
add('u8_cont_start', b'\x80abc')
add('u8_trunc2', b'a\xc3')
add('u8_trunc3', b'a\xe4\xb8')
add('u8_trunc4', b'a\xf0\x9f\x98')
add('u8_lead_only', b'\xf0')
add('u8_allseq', bytes(range(0x80, 0x100)))
add('u8_punct_emph', b'*\xe2\x80\x94*')
add('u8_nbsp_emph', b'__\xc2\xa0__')
add('u8_before_off1', b'\x80*x*')
add('u8_before_off2', b'\xe2\x80*x*')
add('u8_in_link', b'[a\xf0\x9f](b)')

# container marks
add('ol_10digits', '1234567890. x\n')
add('ol_9digits', '999999999. x\n')
add('ol_zero', '000000001. x\n')
add('ol_tab', '1.\tx\n')
add('ul_star_nl', '-\n+\n*\n')
add('quote_deep', '> '*500 + 'x\n')
add('list_deep', '- '*500 + 'x\n')
add('bracket_deep', '['*800 + 'x' + ']'*800)
add('pipe_edges', '|\n||\n|a|\n|a|\n|-|\n')

# footnotes
add('fn_basic', '[^a]: note\n\nref[^a]\n')
add('fn_dup', '[^a]: one\n[^a]: two\n\nref[^a]\n')
add('fn_empty_label', '[^]: x\n\nref[^]\n')
add('fn_multiline', '[^a]: l1\nl2\nl3\n\nref[^a]\n')
add('fn_followed', '[^a]: l1\n[^b]: l2\n\nref[^a][^b]\n')
add('fn_eof', 'x\n\n[^a]:')
add('fn_long_label', '[^' + 'a'*300 + ']: x\n')
add('fn_in_list', '- [^a]: x\n\nref[^a]\n')
add('fn_in_quote', '> [^a]: x\n\nref[^a]\n')
add('fn_cont_def', '[^a]: x\n  [^b]: y\n')
add('fn_dup_many', ''.join('[^%d]: x\n' % i for i in range(50)) + '\nref[^7]\n')

# misc heavy
add('html_block', '<div>\n' + 'a'*3000 + '\n</div>\n')
add('table_wide', '|' + '|'.join(['a']*200) + '|\n|' + '|'.join(['-']*200) + '|\n')
add('math_spans', '$$' + 'x'*2000 + '$$ $a$ $$\n$$')
add('codespan_run', '`'*50 + 'x' + '`'*50)
add('setext_long', 'a'*3000 + '\n===\n')
add('refdef_many', ''.join('[r%d]: /u\n' % i for i in range(200)) + '\n[r1]\n')

fails = 0
for name, data in sorted(cases.items()):
    p = CASE
    open(p, 'wb').write(data)
    r = subprocess.run([HARNESS, p], capture_output=True)
    if r.returncode != 0:
        fails += 1
        print('=== FAIL', name, 'rc=', r.returncode)
        print(r.stderr.decode('utf-8', 'replace')[:1200])
print('cases=%d fails=%d' % (len(cases), fails))
