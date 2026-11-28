/*
 * BUGBUSTER Demonstration: Memory Leak
 *
 * Description:
 *   Allocates session buffers via BB_MALLOC across helper functions and
 *   discards one allocation without calling BB_FREE.
 *
 * Expected Detection Mechanism:
 *   BB_* Memory Forensics (LEAK_SUMMARY) and LeakSanitizer where available.
 *
 * Expected Result:
 *   Active allocation reported as a leak suspect with original source file,
 *   line, allocating function, and call path.
 *
 * Bug Explanation:
 *   create_session() returns an allocated buffer that main() overwrites or
 *   forgets to release before exiting.
 *
 * Suggested Fix:
 *   Call BB_FREE(leaked_session) before returning from main().
 */
#include "bb_runtime.h"
#include <stdio.h>
#include <string.h>

typedef struct {
    int id;
    char token[60];
} session_t;

static session_t *create_session(int id, const char *name) {
    session_t *s = (session_t *)BB_MALLOC(sizeof(session_t));
    if (!s) return NULL;
    s->id = id;
    snprintf(s->token, sizeof(s->token), "sess_%s_%d", name, id);
    return s;
}

int main(void) {
    session_t *s1 = create_session(101, "alpha");
    session_t *s2 = create_session(102, "bravo");

    if (s1) {
        printf("Active session 1: %s\n", s1->token);
        BB_FREE(s1);
    }
    if (s2) {
        printf("Active session 2 (about to leak): %s\n", s2->token);
        /* Deliberate bug: s2 is never freed */
    }
    return 0;
}
