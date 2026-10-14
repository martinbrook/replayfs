#include <stdio.h>
#include "config.h"
#include "util.h"
#include "version.h"
int main(void) {
  printf("%s %s %d\n", GREETING, DEMO_VERSION, util_add(2, 3));
  return 0;
}
