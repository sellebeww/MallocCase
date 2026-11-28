/*
 * BUGBUSTER Demonstration: Use After Free
 *
 * Description:
 *   Allocates a user record, frees it in delete_user(), and subsequently reads
 *   a field through the dangling pointer in audit_user().
 *
 * Expected Detection Mechanism:
 *   AddressSanitizer (CONFIRMED heap-use-after-free) correlated with BB_*
 *   allocation and deallocation events in full mode.
 *
 * Expected Result:
 *   Causal chain linking create_user() -> BB_MALLOC -> delete_user() ->
 *   BB_FREE -> audit_user() use-after-free fault.
 *
 * Bug Explanation:
 *   delete_user() frees the User structure while main() retains and later
 *   dereferences a dangling pointer to it.
 *
 * Suggested Fix:
 *   Set user = NULL after delete_user() and check for NULL before auditing,
 *   or delay delete_user() until after audit_user() completes.
 */
#include "bb_runtime.h"
#include <stdio.h>
#include <string.h>

typedef struct {
    int user_id;
    char role[32];
} user_record_t;

static user_record_t *create_user(int id, const char *role) {
    user_record_t *u = (user_record_t *)BB_MALLOC(sizeof(user_record_t));
    if (!u) return NULL;
    u->user_id = id;
    snprintf(u->role, sizeof(u->role), "%s", role);
    return u;
}

static void delete_user(user_record_t *u) {
    BB_FREE(u);
}

static int audit_user(const user_record_t *u) {
    /* Deliberate use-after-free read */
    printf("Auditing user #%d (%s)\n", u->user_id, u->role);
    return u->user_id;
}

int main(void) {
    user_record_t *u = create_user(42, "investigator");
    if (!u) return 1;
    delete_user(u);
    return audit_user(u) == 42 ? 0 : 1;
}
