#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <time.h>
#include "md4c.h"
#include "md4c-html.h"

static void out_cb(const MD_CHAR* t, MD_SIZE s, void* u) { unsigned long* n=(unsigned long*)u; *n += s; }
static int eb(MD_BLOCKTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return 0;}
static int lb(MD_BLOCKTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return 0;}
static int es(MD_SPANTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return 0;}
static int ls(MD_SPANTYPE t, void* d, void* u){(void)t;(void)d;(void)u;return 0;}
static int tx(MD_TEXTTYPE t, const MD_CHAR* c, MD_SIZE s, void* u){(void)t;(void)c;(void)s;(void)u;return 0;}
static void dbg(const char* m, void* u){(void)m;(void)u;}

static const unsigned FLAGS[] = {
    0,
    MD_DIALECT_COMMONMARK,
    MD_DIALECT_GITHUB,
    MD_DIALECT_COMMONMARK | MD_FLAG_TABLES | MD_FLAG_STRIKETHROUGH | MD_FLAG_TASKLISTS |
        MD_FLAG_PERMISSIVEURLAUTOLINKS | MD_FLAG_PERMISSIVEAUTOLINKS | MD_FLAG_LATEXMATHSPANS |
        MD_FLAG_WIKILINKS | MD_FLAG_UNDERLINE | MD_FLAG_SUPERSCRIPTS | MD_FLAG_SUBSCRIPTS,
    MD_DIALECT_GITHUB | MD_FLAG_LATEXMATHSPANS | MD_FLAG_WIKILINKS | MD_FLAG_UNDERLINE |
        MD_FLAG_SUPERSCRIPTS | MD_FLAG_SUBSCRIPTS | MD_FLAG_PERMISSIVEURLAUTOLINKS,
    MD_DIALECT_COMMONMARK | MD_FLAG_NOHTML | MD_FLAG_NOHTMLBLOCKS | MD_FLAG_NOINDENTEDCODEBLOCKS |
        MD_FLAG_TABLES | MD_FLAG_WIKILINKS | MD_FLAG_LATEXMATHSPANS,
    MD_FLAG_FOOTNOTES,
    MD_DIALECT_GITHUB | MD_FLAG_FOOTNOTES | MD_FLAG_TABLES | MD_FLAG_WIKILINKS,
};

static void run_all(const char* buf, size_t len)
{
    unsigned long out = 0;
    for(size_t i = 0; i < sizeof(FLAGS)/sizeof(FLAGS[0]); i++) {
        md_html(buf, (MD_SIZE)len, out_cb, &out, FLAGS[i], 0);
        md_html(buf, (MD_SIZE)len, out_cb, &out, FLAGS[i], MD_HTML_FLAG_VERBATIM_ENTITIES);
        md_html(buf, (MD_SIZE)len, out_cb, &out, FLAGS[i], MD_HTML_FLAG_SKIP_UTF8_BOM);
        MD_PARSER p; memset(&p, 0, sizeof(p));
        p.flags = FLAGS[i];
        p.enter_block = eb; p.leave_block = lb; p.enter_span = es; p.leave_span = ls;
        p.text = tx; p.debug_log = dbg;
        md_parse(buf, (MD_SIZE)len, &p, NULL);
    }
}

static const char* SEEDS[] = {
    "# h\n\n*a* **b** `c` [d](e) ![f](g \"h\")\n",
    "&#x10ffff; &#999999999; &#xd800; &nbsp; &amp; &#0; &#xFFFFFFFFF;\n",
    "<http://a.b/c?d=e&f=g> www.a.b/c http://x.y/z?q=1&r=2 mailto:a@b\n",
    "| a | b |\n|:--|--:|\n| `x|y` | z |\n\n|*|\n",
    "[^1]: note text\n\nref [^1] and [^x]\n\n[link]: /u \"t\"\n\n[link][] [link]\n",
    "$$x^2$$ $a$ $$`b`$$\n\n~~s~~ __u__ ^sup^ ~sub~ [[wiki|t]]\n",
    "> a\n> > b\n> - c\n\n1. x\n   - y\n\n     code\n",
    "```\n<x>&amp;\n```\n\n    indented <b>\n\n<!-- c -->\n\n<div>\n*raw*\n</div>\n",
    "- [ ] a\n- [x] b\n\nA|B\n-|-\n1|2\n",
    "a\u00e9\u4e2d\U0001F600b \xff\xfe\xc3 \xe4\xb8 \xf0\x9f\x98\n",
    "[a]: b\n[c]: <d>\n[e]: f 'g'\n\n*[a]* **<c>**\n",
    "text\\\nline\\\\ `code` ``x`y`` ```z```\n",
    "Setext\n===\n\n---\n\n***\n\n- - -\n",
    "[[a|b|c]] [[a]] ![[x]]\n\n|a|b|\n|-|-|\n|c\\|d|e|\n",
    "<a href=\"x\">y</a> <br/> <script>z</script>\n\n&amp;amp;\n",
    "1) a\n2) b\n\n1. c\n\n> quote\n\n\tcode tab\n",
};
#define NSEEDS (sizeof(SEEDS)/sizeof(SEEDS[0]))

static const unsigned char ALPHA[] = "abc \n\t*_`~^$|[](){}<>#&;:!\\\"'/-+=0123456789\x80\xc0\xe0\xf0\xff\x00\x7f";

int main(int argc, char** argv)
{
    int secs = (argc > 1) ? atoi(argv[1]) : 60;
    unsigned seed = (argc > 2) ? (unsigned)atoi(argv[2]) : 12345u;
    srand(seed);
    time_t t0 = time(NULL);
    unsigned long iters = 0, crashes = 0;
    static char buf[8192];
    static char crashpath[128];

    while((time(NULL) - t0) < secs) {
        const char* s = SEEDS[rand() % NSEEDS];
        size_t len = strlen(s);
        if(len > 4000) len = 4000;
        memcpy(buf, s, len);
        int ops = 1 + rand() % 4;
        for(int k = 0; k < ops; k++) {
            int op = rand() % 4;
            if(op == 0 && len < 8000) { /* insert */
                size_t pos = (size_t)rand() % (len + 1);
                unsigned char c = ALPHA[rand() % (sizeof(ALPHA) - 1)];
                memmove(buf + pos + 1, buf + pos, len - pos);
                buf[pos] = (char)c; len++;
            } else if(op == 1 && len > 2) { /* delete range */
                size_t pos = (size_t)rand() % len;
                size_t n = 1 + (size_t)rand() % 8;
                if(pos + n > len) n = len - pos;
                memmove(buf + pos, buf + pos + n, len - pos - n);
                len -= n;
            } else if(op == 2 && len < 4000) { /* duplicate range */
                size_t pos = (size_t)rand() % len;
                size_t n = 1 + (size_t)rand() % 16;
                if(pos + n > len) n = len - pos;
                if(len + n < sizeof(buf)) {
                    memmove(buf + pos + n, buf + pos, len - pos);
                    memcpy(buf + pos, buf + pos + n, n);
                    len += n;
                }
            } else if(op == 3) { /* splice another seed */
                const char* s2 = SEEDS[rand() % NSEEDS];
                size_t l2 = strlen(s2);
                if(len + l2 < sizeof(buf)) { memcpy(buf + len, s2, l2); len += l2; }
            }
        }
        iters++;
        pid_t pid = fork();
        if(pid == 0) {
            run_all(buf, len);
            _exit(0);
        }
        int st = 0;
        waitpid(pid, &st, 0);
        if(!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            crashes++;
            snprintf(crashpath, sizeof(crashpath), "crash-%lu.md", crashes);
            FILE* f = fopen(crashpath, "wb"); fwrite(buf, 1, len, f); fclose(f);
            fprintf(stderr, "CRASH #%lu status=%d saved %s (len=%zu)\n", crashes, st, crashpath, len);
        }
    }
    printf("iters=%lu crashes=%lu\n", iters, crashes);
    return 0;
}
