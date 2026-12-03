#include <stdio.h>

#include "osqcompat.h"

int main(void) {
    printf("osq-compat %d\n", osq_compat_answer());
    return 0;
}
