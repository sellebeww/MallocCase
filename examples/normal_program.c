/*
 * BUGBUSTER Demonstration: Normal Clean Program
 *
 * Description:
 *   Properly allocates, resizes with BB_REALLOC, processes, and releases all
 *   heap memory without memory safety or undefined behavior issues.
 *
 * Expected Detection Mechanism:
 *   BB_* Memory Forensics + -finstrument-functions + Sanitizers.
 *
 * Expected Result:
 *   Clean exit (0), balanced heap statistics (0 leaks), and INFORMATIONAL
 *   clean-execution summary.
 *
 * Bug Explanation:
 *   N/A — baseline healthy C program.
 *
 * Suggested Fix:
 *   N/A.
 */
#include "bb_runtime.h"
#include <stdio.h>

static int *build_sequence(size_t count) {
    int *arr = (int *)BB_CALLOC(count, sizeof(int));
    if (!arr) return NULL;
    for (size_t i = 0; i < count; i++) {
        arr[i] = (int)(i + 1) * 3;
    }
    return arr;
}

static int sum_array(const int *arr, size_t count) {
    int sum = 0;
    for (size_t i = 0; i < count; i++) {
        sum += arr[i];
    }
    return sum;
}

int main(void) {
    size_t n = 4;
    int *nums = build_sequence(n);
    if (!nums) return 1;

    int *grown = (int *)BB_REALLOC(nums, 8 * sizeof(int));
    if (!grown) {
        BB_FREE(nums);
        return 1;
    }
    nums = grown;
    for (size_t i = n; i < 8; i++) {
        nums[i] = (int)(i + 1) * 3;
    }

    int total = sum_array(nums, 8);
    printf("Sequence sum (8 elements): %d\n", total);
    BB_FREE(nums);
    return 0;
}
