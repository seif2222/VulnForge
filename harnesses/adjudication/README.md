# Adjudication kit

Tools for taking a ranked list of candidate functions and settling each one: either a
reproducible sanitizer finding, or a read-and-dismissed note with a reason.

A score is a lead. This kit is how a lead becomes a statement someone can defend, and
how an empty lead becomes an honest "nothing here" instead of "looks fine".

Everything runs against the target's public API. Nothing here calls an internal
function directly, patches the source, or reads private state.

## What is in here

| File          | What it does                                                                                                                                       |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `harness.c`   | Reads one input file and runs it through the public API under ASan and UBSan, over several flag sets.                                              |
| `guard.c`     | Same, but the input sits against unmapped guard pages, so a read one byte past the end (or before the start) faults instead of landing in padding. |
| `harness2.c`  | Makes each parser callback fail at every call position, in turn, to walk the error and cleanup paths.                                              |
| `fuzz.c`      | Mutation loop: forks per case, runs every flag set, saves any input that kills a child as `crash-N.md`.                                            |
| `probes.py`   | Targeted cases aimed at renderer and decoder behaviour: entities, URLs, UTF-8 edge cases, container marks, footnotes, stress constructs.           |
| `probes2.py`  | NUL bytes, BOM, CR/CRLF, tabs, and constructs cut off at end of input.                                                                             |
| `probes3.py`  | Link titles, reference definitions, line merging and HTML comments.                                                                                |
| `patho.py`    | The stress shapes that break parsers: deep nesting, unclosed runs, huge tables, thousands of definitions. Takes N as an argument.                  |
| `guardrun.py` | Runs the `probes.py` set plus boundary cases through `guard.c` in both alignments.                                                                 |

The flag sets, includes and case lists are written against md4c's public API
(`md_parse`, `md_html`). Another C parser needs its own flag sets and probes; the
structure carries over unchanged.

## Building

Build the target together with the harness. AddressSanitizer and
UndefinedBehaviorSanitizer are the point, so keep `-fsanitize=address,undefined`:

```
gcc -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer \
  -I<target>/src harness.c <target>/src/*.c -o h
gcc -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer \
  -I<target>/src guard.c <target>/src/*.c -o g
gcc -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer \
  -I<target>/src harness2.c <target>/src/*.c -o h2
gcc -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer \
  -I<target>/src fuzz.c <target>/src/*.c -o fz
```

A target with files that define `main` (a CLI, a bundled dependency) needs those
excluded from the link line. Clang is not required; the kit works with gcc alone. What
gcc does not give you is libFuzzer's coverage feedback, so `fuzz.c` is a blind mutator
and the probe and stress sets carry the structural coverage.

## Running

```
./h case.md                                  # one input, all flag sets
./g case.md at_end ; ./g case.md at_start    # guard-page alignments
./h2 case.md                                 # callback failure at every position
./fz 100 12345                               # 100 seconds, seed 12345
HARNESS=./h GUARD=./g python3 probes.py
HARNESS=./h GUARD=./g python3 guardrun.py
HARNESS=./h python3 patho.py 5000
```

`HARNESS` and `GUARD` name the binaries the Python runners drive; they default to
`./h` and `./g` in the current directory. Each runner writes its current input to a
temp file, runs it, and prints `FAIL` with the sanitizer report when a run does not
exit clean.

Set `ASAN_OPTIONS=detect_leaks=0` for the bulk runs: a leak is worth knowing about but
it is not the finding this kit is looking for, and leak reports on intentional
ownership handoff drown the signal.

## What an empty result means

It means these inputs, on this build, produced no sanitizer finding. It does not mean
the code is safe, and it does not mean the function is clean in general. What it does
buy is a defensible sentence: the function was read, and this specific set of inputs
was tried against it.

So an empty pass is still per-function work, not a blanket verdict:

- read the function before or after probing it, and write down why it holds;
- say which inputs were tried and which flag sets were live;
- if the only reason a function is unreachable is a build option or a platform guard,
  say that, and say how you checked (`nm` on the built object is enough);
- never upgrade "no crash found" into "no bug here".

## What counts as a finding

A finding is a crash the sanitizer reports, reproduced through the public API, with an
input small enough to read. Anything else stays a lead.

Two things routinely look like findings and are not:

- a crash that needs the harness to fill a struct by hand, or to call in with a state
  the public API cannot produce, is a harness artefact;
- a read inside a buffer the harness allocated generously, such as a NUL-terminated
  copy of an input that the API only promised `size` bytes of. `guard.c` exists for
  exactly this: it maps the byte after the input and the byte before it as PROT_NONE,
  so the generous-padding class of false negative cannot happen.

If a crash survives both of those, stop and handle it as a disclosure before it goes
anywhere near a document.
