#include <ctype.h>
#include "util.h"
static char buf[256];
const char *strbuf_upper(const char *s) {
  int i = 0;
  for (; s[i] && i < 255; i++) buf[i] = (char)toupper((unsigned char)s[i]);
  buf[i] = 0;
  return buf;
}
