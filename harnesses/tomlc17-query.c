/* Whole-input harness for tomlc17 that also drives the lookup API.
 *
 * The input is one whole TOML document. After parsing, every key in the tree is
 * looked up with toml_get(), and dotted paths are rebuilt from the parsed keys
 * and looked up with toml_seek(). Those two functions are what an application
 * calls on untrusted documents, so they get the fuzz input too.
 *
 *   vulnforge fuzz <path-to-tomlc17> --harness <this file> \
 *     --seeds <path-to-tomlc17>/test --exclude compat/ --iterations 5000
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tomlc17.h"

static void probe(toml_datum_t table, int depth) {
  if (depth > 4 || table.type != TOML_TABLE) return;
  for (int32_t i = 0; i < table.u.tab.size; i++) {
    const char *key = table.u.tab.key[i];
    if (key == NULL) continue;
    toml_datum_t value = toml_get(table, key);
    if (value.type == TOML_TABLE) {
      probe(value, depth + 1);
      for (int32_t j = 0; j < value.u.tab.size; j++) {
        const char *child = value.u.tab.key[j];
        if (child == NULL) continue;
        char path[256];
        int n = snprintf(path, sizeof(path), "%s.%s", key, child);
        if (n > 0 && n < (int)sizeof(path)) {
          toml_datum_t found = toml_seek(table, path);
          (void)found;
        }
      }
    } else if (value.type == TOML_ARRAY) {
      for (int32_t j = 0; j < value.u.arr.size; j++) probe(value.u.arr.elem[j], depth + 1);
    }
  }
}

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

int main(int argc, char **argv) {
  if (argc < 2) return 0;
  size_t len = 0;
  char *text = read_file(argv[1], &len);
  if (text == NULL) return 0;
  toml_result_t result = toml_parse(text, (int)len);
  if (result.ok) probe(result.toptab, 0);
  toml_free(result);
  free(text);
  return 0;
}
