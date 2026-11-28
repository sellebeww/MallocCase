/*
 * BUGBUSTER Demonstration: Invalid Memory Access
 *
 * Description:
 *   Dereferences a NULL pointer returned by a failed lookup helper.
 *
 * Expected Detection Mechanism:
 *   AddressSanitizer / UndefinedBehaviorSanitizer / OS signal capture.
 *
 * Expected Result:
 *   CONFIRMED invalid memory access / SEGV inside process_record().
 *
 * Bug Explanation:
 *   lookup_record() returns NULL for negative IDs, and process_record()
 *   writes through the pointer without checking for NULL.
 *
 * Suggested Fix:
 *   Validate `if (!rec) return -1;` before dereferencing rec->value.
 */
#include "bb_runtime.h"
#include <stdio.h>

typedef struct {
    int id;
    int value;
} record_t;

static record_t *lookup_record(int id) {
    if (id < 0) {
        return NULL;
    }
    static record_t found = { 1, 100 };
    return &found;
}

static int process_record(int id) {
    record_t *rec = lookup_record(id);
    /* Deliberate NULL dereference */
    rec->value += 10;
    return rec->value;
}

int main(void) {
    int v = process_record(-1);
    printf("Processed value: %d\n", v);
    return 0;
}
