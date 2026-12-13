#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "md4c.h"
#include "md4c-html.h"

static void out_cb(const MD_CHAR* text, MD_SIZE size, void* ud)
{
    unsigned long* n = (unsigned long*)ud;
    *n += size;
}

static int eb(MD_BLOCKTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return 0;}
static int lb(MD_BLOCKTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return 0;}
static int es(MD_SPANTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return 0;}
static int ls(MD_SPANTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return 0;}
static int tx(MD_TEXTTYPE t, const MD_CHAR* c, MD_SIZE s, void* u){(void)t;(void)c;(void)s;(void)u;return 0;}
static void dbg(const char* m, void* u){(void)m;(void)u;}
static int attr_cb(const MD_CHAR* a, MD_SIZE s, void* u) { (void)a;(void)s;(void)u; return 0; }

static const unsigned FLAG_SETS[] = {
    0,
    MD_DIALECT_COMMONMARK,
    MD_DIALECT_GITHUB,
    MD_DIALECT_COMMONMARK | MD_FLAG_TABLES | MD_FLAG_STRIKETHROUGH | MD_FLAG_TASKLISTS |
        MD_FLAG_PERMISSIVEURLAUTOLINKS | MD_FLAG_PERMISSIVEAUTOLINKS | MD_FLAG_LATEXMATHSPANS |
        MD_FLAG_WIKILINKS | MD_FLAG_UNDERLINE | MD_FLAG_SUPERSCRIPTS | MD_FLAG_SUBSCRIPTS |
        MD_FLAG_NOHTML | MD_FLAG_NOHTMLBLOCKS | MD_FLAG_NOINDENTEDCODEBLOCKS,
    MD_DIALECT_GITHUB | MD_FLAG_LATEXMATHSPANS | MD_FLAG_WIKILINKS | MD_FLAG_UNDERLINE |
        MD_FLAG_SUPERSCRIPTS | MD_FLAG_SUBSCRIPTS | MD_FLAG_PERMISSIVEURLAUTOLINKS,
    MD_FLAG_FOOTNOTES,
    MD_DIALECT_GITHUB | MD_FLAG_FOOTNOTES | MD_FLAG_TABLES | MD_FLAG_WIKILINKS,
    MD_DIALECT_COMMONMARK | MD_FLAG_FOOTNOTES | MD_FLAG_LATEXMATHSPANS | MD_FLAG_TASKLISTS,
};

int main(int argc, char** argv)
{
    if(argc < 2) { fprintf(stderr, "usage: %s FILE\n", argv[0]); return 2; }
    FILE* f = fopen(argv[1], "rb");
    if(!f) { perror("fopen"); return 2; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char* buf = malloc((size_t)sz + 1);
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[rd] = 0;


    for(size_t i = 0; i < sizeof(FLAG_SETS)/sizeof(FLAG_SETS[0]); i++) {
        unsigned long out = 0;
        int rc = md_html(buf, (MD_SIZE)rd, out_cb, &out, FLAG_SETS[i], 0);
        if(rc != 0) { fprintf(stderr, "md_html rc=%d set=%zu\n", rc, i); }
        /* also drive md_parse with a callback set that exercises the parser paths */
        MD_PARSER p;
        memset(&p, 0, sizeof(p));
        p.flags = FLAG_SETS[i];
        p.enter_block = eb; p.leave_block = lb; p.enter_span = es; p.leave_span = ls;
        p.text = tx; p.debug_log = dbg; p.syntax = NULL;
        md_parse(buf, (MD_SIZE)rd, &p, NULL);
    }
    free(buf);
    printf("OK %ld\n", sz);
    return 0;
}
