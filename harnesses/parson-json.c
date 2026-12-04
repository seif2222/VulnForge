/* Whole-input harness for parson (https://github.com/kgabis/parson).
 *
 *   vulnforge fuzz <path-to-parson> --harness <this file> \
 *     --seeds <path-to-parson>/tests --iterations 2000
 */
#include <stdio.h>
#include <stdlib.h>

#include "parson.h"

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
  JSON_Value *root = json_parse_string(text);
  if (root != NULL) json_value_free(root);
  JSON_Value *with_comments = json_parse_string_with_comments(text);
  if (with_comments != NULL) json_value_free(with_comments);
  free(text);
  return 0;
}
