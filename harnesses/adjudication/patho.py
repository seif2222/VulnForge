import subprocess, sys, time
import os, tempfile
CASE = os.path.join(tempfile.gettempdir(), 'adjudication-case.md')
HARNESS = os.environ.get('HARNESS', './h')
GUARD = os.environ.get('GUARD', './g')


N = int(sys.argv[1]) if len(sys.argv) > 1 else 5000

cases = {
    'nested_strong_emph': ("*a **a " * N) + "b" + (" a** a*" * N),
    'emph_closers_no_openers': "a_ " * N,
    'emph_openers_no_closers': "_a " * N,
    'three_emph_openers': "a***" * N,
    'link_closers': "a]" * N,
    'link_openers': "[a" * N,
    'mismatched': "*a_ " * N,
    'openers_closers_mod3': "a**b" + ("c* " * N),
    'link_openers_emph_closers': "[ a_" * N,
    'hard_link_emph': "**x [a*b**c*](d)",
    'nested_brackets': ("[" * N) + "a" + ("]" * N),
    'nested_block_quotes': ("> " * N) + "a",
    'backticks': "".join("e" + "`" * x for x in range(1, min(N, 999))),
    'many_links': "[t](/u) " * N,
    'imgs_brackets_in_urls': "[![img](url[)]() " * N,
    'many_references': "".join("[%d]: u\n" % x for x in range(1, N)) + "[0] " * N,
    'deeply_nested_lists': "".join("  " * x + "* a\n" for x in range(0, min(N, 900))),
    'html_openers_closers': "<>" * N,
    'html_pi_openers': "x" + "<?" * N,
    'html_cdata': "x" + "<![CDATA[" * N,
    'backticks_escapes': "\\``" * N,
    'broken_link_titles': "[ (](" * N,
    'broken_thematic_break': "* " * N + "a",
    'nested_invalid_link_refs': ("[" * N) + ("]" * N) + "\n\n[a]: /b",
    'broken_permissive_autolinks': "www._" * N + "x",
    'huge_table': "th|" * N + "\n" + "-|" * N + "\n" + "td\n" * N,
    'many_broken_links': "]([\n" * N,
    'link_ref_instantiations': "[x]: " + "x" * N + "\n[x]" * N,
    'nested_footnote_refs': "[^na]:\n\n" + "[^" * N + "x" + "]" * N,
    'implicit_nested_blocks': "- " * N + "x\n" + "\n" * N,
    'implicit_nested_blocks_alt': "- " * N + "x\n" + "\n  \n" * N,
    'invalid_autolinks': "www.xx.xx#(" * N + "[x]()",
    'footnote_defs_many': "".join("[^%d]: body %d\n" % (i, i) for i in range(N)) + "\nref[^3]\n",
    'footnote_multiline_deep': "[^a]: " + "x\n" * N,
    'table_pipes_run': "|" * (N * 4) + "\n" + "|-" * N + "\n",
}

fails = 0
for name, data in cases.items():
    if isinstance(data, str):
        data = data.encode('utf-8', 'surrogatepass')
    p = '/tmp/md4c-build/case.md'
    open(p, 'wb').write(data)
    t0 = time.time()
    try:
        r = subprocess.run([HARNESS, p], capture_output=True, timeout=90)
    except subprocess.TimeoutExpired:
        print('TIMEOUT', name, 'len=', len(data))
        continue
    dt = time.time() - t0
    status = 'ok' if r.returncode == 0 else 'FAIL rc=%d' % r.returncode
    if r.returncode != 0:
        fails += 1
        print('=== %s %s len=%d (%.1fs)' % (status, name, len(data), dt))
        print(r.stderr.decode('utf-8', 'replace')[:1500])
    else:
        print('ok %-32s len=%-8d %.2fs' % (name, len(data), dt))
print('N=%d cases=%d fails=%d' % (N, len(cases), fails))
