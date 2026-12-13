/* Guard-page harness: places the input so that the byte just past the end
 * (and, in the second pass, the byte just before the start) is unmapped.
 * Any read outside [0, size) faults instead of being masked by padding. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "md4c.h"
#include "md4c-html.h"

static void out_cb(const MD_CHAR* t, MD_SIZE s, void* u) { unsigned long* n=(unsigned long*)u; *n += s; }
static int eb(MD_BLOCKTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return 0;}
static int lb(MD_BLOCKTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return 0;}
static int es(MD_SPANTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return 0;}
static int ls(MD_SPANTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return 0;}
static int tx(MD_TEXTTYPE t, const MD_CHAR* c, MD_SIZE s, void* u){(void)t;(void)c;(void)s;(void)u;return 0;}

static const unsigned FLAGS[] = {
    0,
    MD_DIALECT_COMMONMARK,
    MD_DIALECT_GITHUB,
    MD_DIALECT_COMMONMARK | MD_FLAG_TABLES | MD_FLAG_STRIKETHROUGH | MD_FLAG_TASKLISTS |
        MD_FLAG_PERMISSIVEURLAUTOLINKS | MD_FLAG_PERMISSIVEAUTOLINKS | MD_FLAG_LATEXMATHSPANS |
        MD_FLAG_WIKILINKS | MD_FLAG_UNDERLINE | MD_FLAG_SUPERSCRIPTS | MD_FLAG_SUBSCRIPTS,
    MD_FLAG_FOOTNOTES,
    MD_DIALECT_GITHUB | MD_FLAG_FOOTNOTES | MD_FLAG_TABLES | MD_FLAG_WIKILINKS,
};

int main(int argc, char** argv)
{
    if(argc < 2) { fprintf(stderr, "usage: %s FILE [at_end|at_start]\n", argv[0]); return 2; }
    int at_end = (argc > 2 && strcmp(argv[2], "at_start") != 0);
    FILE* f = fopen(argv[1], "rb");
    if(!f) { perror("fopen"); return 2; }
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    char* tmp = malloc((size_t)sz + 1);
    size_t rd = fread(tmp, 1, (size_t)sz, f);
    fclose(f);
    if(rd > 4096) rd = 4096;   /* keep inside one page */

    long pg = sysconf(_SC_PAGESIZE);
    char* base = mmap(NULL, (size_t)pg * 3, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if(base == MAP_FAILED) { perror("mmap"); return 2; }
    mprotect(base, (size_t)pg, PROT_NONE);
    mprotect(base + pg * 2, (size_t)pg, PROT_NONE);

    char* data = at_end ? (base + pg * 2 - rd) : (base + pg);
    memcpy(data, tmp, rd);
    free(tmp);

    unsigned long out = 0;
    for(size_t i = 0; i < sizeof(FLAGS)/sizeof(FLAGS[0]); i++) {
        md_html(data, (MD_SIZE)rd, out_cb, &out, FLAGS[i], 0);
        md_html(data, (MD_SIZE)rd, out_cb, &out, FLAGS[i], MD_HTML_FLAG_VERBATIM_ENTITIES);
        MD_PARSER p; memset(&p, 0, sizeof(p));
        p.flags = FLAGS[i];
        p.enter_block = eb; p.leave_block = lb; p.enter_span = es; p.leave_span = ls; p.text = tx;
        md_parse(data, (MD_SIZE)rd, &p, NULL);
    }
    printf("OK %zu %s\n", rd, at_end ? "at_end" : "at_start");
    return 0;
}
