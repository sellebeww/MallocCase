/*
 * BUGBUSTER Demonstration: Stack Buffer Overflow
 *
 * Description:
 *   Writes beyond the bounds of an 8-element stack-allocated buffer.
 *
 * Expected Detection Mechanism:
 *   AddressSanitizer (CONFIRMED stack-buffer-overflow).
 *
 * Expected Result:
 *   ASan detects an out-of-bounds stack write inside fill_stack_frame().
 *
 * Bug Explanation:
 *   The loop writes 12 integers into an array declared with space for 8.
 *
 * Suggested Fix:
 *   Bound the loop using sizeof(slots) / sizeof(slots[0]).
 */
#include "bb_runtime.h"
#include <stdio.h>

static int fill_stack_frame(int count) {
    int slots[8];
    for (int i = 0; i < count; i++) {
        slots[i] = i * 10; /* Deliberate stack overflow when count > 8 */
    }
    return slots[0];
}

int main(void) {
    volatile int n = 12;
    int res = fill_stack_frame(n);
    printf("Result: %d\n", res);
    return 0;
}
