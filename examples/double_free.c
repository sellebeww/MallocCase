/*
 * BUGBUSTER Demonstration: Double Free
 *
 * Description:
 *   Frees the same heap allocation twice across two cleanup routines.
 *
 * Expected Detection Mechanism:
 *   Controlled BB_FREE interception (tracked/full mode) or AddressSanitizer
 *   (sanitize mode).
 *
 * Expected Result:
 *   Duplicate deallocation detected and linked back to the original
 *   allocation and the first free event.
 *
 * Bug Explanation:
 *   cleanup_primary() releases the buffer without clearing the caller's alias,
 *   and cleanup_fallback() attempts to free the same pointer again.
 *
 * Suggested Fix:
 *   Pass a pointer-to-pointer and set *buf = NULL after BB_FREE(), or enforce
 *   single-owner cleanup.
 */
#include "bb_runtime.h"
#include <stdio.h>
#include <string.h>

static void cleanup_primary(char *buf) {
    printf("Primary cleanup freeing %p\n", (void *)buf);
    BB_FREE(buf);
}

static void cleanup_fallback(char *buf) {
    printf("Fallback cleanup attempting second free on %p\n", (void *)buf);
    BB_FREE(buf);
}

int main(void) {
    char *packet = (char *)BB_MALLOC(128);
    if (!packet) return 1;
    snprintf(packet, 128, "forensic-packet-payload");
    printf("Payload: %s\n", packet);

    cleanup_primary(packet);
    cleanup_fallback(packet);
    return 0;
}
