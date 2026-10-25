#include <stdio.h>
#include "plugins.h"
#include "util.h"
int main(void) {
  puts(strbuf_upper("other"));
  puts(PLUGINS);
  return 0;
}
