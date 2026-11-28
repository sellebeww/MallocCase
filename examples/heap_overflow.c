/*
 * BUGBUSTER Demonstration: Heap Buffer Overflow
 *
 * Description:
 *   Allocates a 16-byte heap buffer and writes 24 bytes into it.
 *
 * Expected Detection Mechanism:
 *   AddressSanitizer (CONFIRMED heap-buffer-overflow) correlated with BB_*
 *   allocation record in full mode.
 *
 * Expected Result:
 *   ASan reports a heap-buffer-overflow write past the 16-byte allocation.
 *
 * Bug Explanation:
 *   fill_payload() iterates up to 24 bytes regardless of the 16-byte capacity.
 *
 * Suggested Fix:
 *   Pass the allocated capacity to fill_payload() and check index < cap.
 */
#include "bb_runtime.h"
#include <stdio.h>

static void fill_payload(char *buf, size_t write_len) {
    for (size_t i = 0; i < write_len; i++) {
        buf[i] = (char)('A' + (int)(i % 26));
    }
}

int main(void) {
    char *buf = (char *)BB_MALLOC(16);
    if (!buf) return 1;
    fill_payload(buf, 24); /* Deliberate 8-byte heap overflow */
    printf("First byte: %c\n", buf[0]);
    BB_FREE(buf);
    return 0;
}
