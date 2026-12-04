/* Whole-input harness for tomlc17 (https://github.com/cktan/tomlc17).
 *
 * The fuzz input is one whole TOML document. That is how toml_parse() is really
 * called: a buffer plus its length, no NUL needed. After a successful parse the
 * tree is walked so array and table accessors run on every node.
 *
 *   vulnforge fuzz <path-to-tomlc17> --harness <this file> \
 *     --seeds <path-to-tomlc17>/test --exclude compat/ --iterations 2000
 *
 * compat/ holds a tomlc99 copy that redefines the same symbols, so it is left
 * out of the build.
 */
#include <stdio.h>
#include <stdlib.h>

#include "tomlc17.h"

static char *read_file(const char *path, size_t *out_len) {
  FILE *f = fopen(path, "rb");
  if (f == NULL) return NULL;
  size_t cap = 4096, len = 0;
  char *buf = (char *)malloc(cap);
  if (buf == NULL) {
    fclose(f);
    return NULL;
  }
  for (;;) {
    if (len == cap) {
      cap *= 2;
      char *bigger = (char *)realloc(buf, cap);
      if (bigger == NULL) {
        free(buf);
        fclose(f);
        return NULL;
      }
      buf = bigger;
    }
    size_t got = fread(buf + len, 1, cap - len, f);
    len += got;
    if (got == 0) break;
  }
  fclose(f);
  if (len == cap) {
    char *bigger = (char *)realloc(buf, cap + 1);
    if (bigger == NULL) {
      free(buf);
      return NULL;
    }
    buf = bigger;
  }
  buf[len] = '\0';
  *out_len = len;
  return buf;
}

static void walk(toml_datum_t d, int depth) {
  if (depth > 8) return;
  switch (d.type) {
    case TOML_TABLE:
      for (int32_t i = 0; i < d.u.tab.size; i++) walk(d.u.tab.value[i], depth + 1);
      break;
    case TOML_ARRAY:
      for (int32_t i = 0; i < d.u.arr.size; i++) walk(d.u.arr.elem[i], depth + 1);
      break;
    default:
      break;
  }
}

int main(int argc, char **argv) {
  if (argc < 2) return 0;
  size_t len = 0;
  char *text = read_file(argv[1], &len);
  if (text == NULL) return 0;
  toml_result_t result = toml_parse(text, (int)len);
  if (result.ok) walk(result.toptab, 0);
  toml_free(result);
  free(text);
  return 0;
}
