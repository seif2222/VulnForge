#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "md4c.h"

static long calls = 0;
static long fail_after = -1;

static int should_fail(void)
{
    calls++;
    if(fail_after >= 0 && calls > fail_after)
        return -1;
    return 0;
}

static int eb(MD_BLOCKTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return should_fail();}
static int lb(MD_BLOCKTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return should_fail();}
static int es(MD_SPANTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return should_fail();}
static int ls(MD_SPANTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return should_fail();}
static int tx(MD_TEXTTYPE t, const MD_CHAR* c, MD_SIZE s, void* u){(void)t;(void)c;(void)s;(void)u;return should_fail();}

static const unsigned FLAGS[] = {
    0,
    MD_DIALECT_GITHUB,
    MD_DIALECT_COMMONMARK | MD_FLAG_TABLES | MD_FLAG_STRIKETHROUGH | MD_FLAG_TASKLISTS |
        MD_FLAG_PERMISSIVEURLAUTOLINKS | MD_FLAG_PERMISSIVEAUTOLINKS | MD_FLAG_LATEXMATHSPANS |
        MD_FLAG_WIKILINKS | MD_FLAG_UNDERLINE | MD_FLAG_SUPERSCRIPTS | MD_FLAG_SUBSCRIPTS,
    MD_FLAG_FOOTNOTES,
    MD_DIALECT_GITHUB | MD_FLAG_FOOTNOTES | MD_FLAG_TABLES | MD_FLAG_WIKILINKS,
};

int main(int argc, char** argv)
{
    if(argc < 2) { fprintf(stderr, "usage: %s FILE\n", argv[0]); return 2; }
    FILE* f = fopen(argv[1], "rb");
    if(!f) { perror("fopen"); return 2; }
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    char* buf = malloc((size_t)sz + 1);
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f); buf[rd] = 0;

    for(size_t fi = 0; fi < sizeof(FLAGS)/sizeof(FLAGS[0]); fi++) {
        /* Count the calls in a clean pass, then fail at every position. */
        MD_PARSER p; memset(&p, 0, sizeof(p));
        p.flags = FLAGS[fi];
        p.enter_block = eb; p.leave_block = lb; p.enter_span = es; p.leave_span = ls; p.text = tx;
        calls = 0; fail_after = -1;
        md_parse(buf, (MD_SIZE)rd, &p, NULL);
        long total = calls;
        if(total > 4000) total = 4000;
        for(long k = 0; k <= total; k++) {
            calls = 0; fail_after = k;
            md_parse(buf, (MD_SIZE)rd, &p, NULL);
        }
    }
    free(buf);
    printf("OK %ld\n", sz);
    return 0;
}
