# Hand-written harnesses

The generated harness covers a function that takes a pointer and a length. It cannot
cover a function that takes a struct, a `FILE *`, or a whole library entry point. For
those, write a harness here and pass it to the fuzzer:

```
vulnforge fuzz <project> --harness harnesses/tomlc17-parse.c \
  --seeds <project>/test --exclude compat/ --iterations 2000
```

A harness is a normal C program with three rules:

1. It has a `main(int argc, char **argv)` that reads the input file named in `argv[1]`.
2. It calls the target's public API on those bytes and frees what the API allocates.
3. It never calls `system`, `popen`, `exec*`, `fork`, `remove`, `unlink`, `rename`,
   `chmod`, `socket`, `connect` or the Windows equivalents. The fuzzer refuses a
   harness that does, and refuses a project whose remaining files reach one, because
   the harness runs on your machine.

The fuzzer compiles your harness together with every `.c` file in the project (minus
files that define `main` and minus `--exclude`), under AddressSanitizer and
UndefinedBehaviorSanitizer, and runs each input as a separate process. Include
directories are the project's own folders, so `#include "tomlc17.h"` works.

`--exclude` takes a file (`src/cli.c`) or a folder (`compat/`, with the trailing
slash). Use it for a bundled copy of another library, or for a file that shells out.

Seeds are ordinary files: `--seeds <dir>` reads up to 500 files of 64 KB or less,
recursively, and mutates them alongside the built-in seeds. A project's own test
corpus is the best seed folder it has.
