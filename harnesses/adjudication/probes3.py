import subprocess
import os, tempfile
CASE = os.path.join(tempfile.gettempdir(), 'adjudication-case.md')
HARNESS = os.environ.get('HARNESS', './h')
GUARD = os.environ.get('GUARD', './g')


cases = {}
def add(n, d):
    cases[n] = d.encode() if isinstance(d, str) else d

# 11/12 link titles and attributes
add('title_dq', '[a](/u "t")\n')
add('title_sq', "[a](/u 't')\n")
add('title_paren', '[a](/u (t))\n')
add('title_unterminated', '[a](/u "t\n')
add('title_newline_inside', '[a](/u "t\nu")\n')
add('title_escaped_quote', '[a](/u "a\\"b")\n')
add('title_empty', '[a](/u "")\n[a](/u \'\')\n[a](/u ())\n')
add('title_entities', '[a](/u "&quot;&#x22;&amp;")\n')
add('title_long', '[a](/u "' + 'x'*3000 + '")\n')
add('title_nested_parens', '[a](/u (a(b)c))\n')
add('attr_both_empty', '[a]()\n[a](<>)\n[a](<> "")\n')
add('attr_allbytes_title', b'[a](/u "' + bytes(range(1,256)) + b'")\n')

# 13 reference definitions
add('refdef_basic', '[a]: /u "t"\n\n[a]\n')
add('refdef_title_next_line', '[a]: /u\n  "t"\n\n[a]\n')
add('refdef_multiline_title', '[a]: /u "t\n  u"\n\n[a]\n')
add('refdef_empty_dest', '[a]: <>\n\n[a]\n')
add('refdef_dup', '[a]: /1\n[a]: /2\n\n[a]\n')
add('refdef_many_dup', ''.join('[a%d]: /u%d\n' % (i % 5, i) for i in range(200)) + '\n[a0]\n')
add('refdef_at_eof', '[a]: /u')
add('refdef_colon_only', '[a]:\n')
add('refdef_long_label', '[' + 'a'*2000 + ']: /u\n\n[' + 'a'*2000 + ']\n')
add('refdef_bracket_forms', '[a]: /u\n\n[a] [a][] [a][a] [][a]\n')
add('refdef_in_list', '- [a]: /u\n\n[a]\n')
add('refdef_in_quote', '> [a]: /u\n\n[a]\n')
add('refdef_tabs', '[a]:\t/u\t"t"\n\n[a]\n')

# 14 line merging
add('merge_hardbreak', 'a  \nb\n')
add('merge_backslash', 'a\\\nb\n')
add('merge_crlf', 'a\r\nb\r\nc\r\n')
add('merge_cr', 'a\rb\rc\r')
add('merge_tabs', '\ta\tb\t\n')
add('merge_long_line', 'a' * 4090)
add('merge_many_short', 'a\n' * 2000)
add('merge_spaces_end', 'a   \n\n   \nb\n')

# 15 html comments
add('comment_basic', '<!-- x -->\n')
add('comment_unterminated', '<!-- x\n')
add('comment_short', '<!-->\n<!--->\n<!---->\n')
add('comment_dashes', '<!-- a -- b --- c -->\n')
add('comment_eof_open', '<!--')
add('comment_nested', '<!-- <!-- --> -->\n')
add('comment_allbytes', b'<!--' + bytes(range(1,256)) + b'-->\n')
add('comment_long', '<!--' + 'x'*3000 + '-->\n')
add('comment_line_break', '<!-- a\nb -->\n')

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
            print(r.stderr.decode('utf-8', 'replace')[:1000])
print('probes3 cases=%d fails=%d' % (len(cases), fails))
