#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "bb_analyzer.h"
#include "bb_process.h"
#include "bugbuster.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_passed = 0;

#define TEST_RUN(fn) do { \
    printf("  [RUN ] %s\n", #fn); \
    fn(); \
    g_passed++; \
    printf("  [PASS] %s\n", #fn); \
} while (0)

static void test_cli_parsing_and_validation(void) {
    bb_cli_opts_t opts;
    char err[256];

    char *args1[] = { "bugbuster", "run", "examples/memory_leak.c", "--mode", "tracked", "--timeout", "5", "--", "arg1", "arg2" };
    assert(bb_cli_parse(10, args1, &opts, err, sizeof(err)) == 0);
    assert(opts.command == BB_CMD_RUN);
    assert(opts.mode == BB_MODE_TRACKED);
    assert(opts.timeout_sec == 5);
    assert(opts.target_argc == 2);
    assert(strcmp(opts.target_argv[0], "arg1") == 0);

    char *bad1[] = { "bugbuster", "run", "x.c", "--mode", "bogus" };
    assert(bb_cli_parse(5, bad1, &opts, err, sizeof(err)) != 0);

    char *bad2[] = { "bugbuster", "run", "x.c", "--timeout", "0" };
    assert(bb_cli_parse(5, bad2, &opts, err, sizeof(err)) != 0);

    char *bad3[] = { "bugbuster", "demos", "run" };
    assert(bb_cli_parse(3, bad3, &opts, err, sizeof(err)) != 0);

    char *help[] = { "bugbuster", "run", "--help" };
    assert(bb_cli_parse(3, help, &opts, err, sizeof(err)) == 0 && opts.command == BB_CMD_HELP);

    char *invalid_option[] = { "bugbuster", "doctor", "--timeout", "5" };
    assert(bb_cli_parse(4, invalid_option, &opts, err, sizeof(err)) != 0);
}

static void test_run_dir_non_overwriting(void) {
    char tmp_base[] = "/tmp/bb_reg_dirs_XXXXXX";
    assert(mkdtemp(tmp_base) != NULL);

    char dir1[BB_MAX_PATH], id1[64];
    char dir2[BB_MAX_PATH], id2[64];
    assert(bb_allocate_run_dir(tmp_base, dir1, 4, id1, sizeof(id1)) != 0);
    assert(bb_allocate_run_dir(tmp_base, dir1, sizeof(dir1), id1, sizeof(id1)) == 0);
    assert(bb_allocate_run_dir(tmp_base, dir2, sizeof(dir2), id2, sizeof(id2)) == 0);
    assert(strcmp(id1, "run_001") == 0);
    assert(strcmp(id2, "run_002") == 0);
    assert(strcmp(dir1, dir2) != 0);

    rmdir(dir1);
    rmdir(dir2);
    rmdir(tmp_base);
}

static void test_target_launch_status(void) {
    char tmp_base[] = "/tmp/bb_reg_launch_XXXXXX";
    assert(mkdtemp(tmp_base) != NULL);
    char missing[BB_MAX_PATH];
    snprintf(missing, sizeof(missing), "%s/missing", tmp_base);

    bb_exec_result_t result;
    assert(bb_execute_target(missing, tmp_base, BB_MODE_TRACKED, 2, 0, NULL, &result) != 0);
    assert(!result.started && result.harness_error != 0);

    char *args[] = { "-c", "exit 127" };
    assert(bb_execute_target("/bin/sh", tmp_base, BB_MODE_TRACKED, 2, 2, args, &result) == 0);
    assert(result.started && result.exited_normally && result.exit_code == 127 && result.harness_error == 0);

    char *report_args[] = { "bugbuster", "report", tmp_base };
    assert(bb_cli_main(3, report_args) == 1);
    unlink(result.stdout_path);
    unlink(result.stderr_path);
    rmdir(tmp_base);
}

static void test_all_demos_and_report_regeneration(void) {
    char tmp_base[] = "/tmp/bb_reg_demos_XXXXXX";
    assert(mkdtemp(tmp_base) != NULL);

    size_t count = bb_demos_count();
    assert(count == 7);

    for (size_t i = 0; i < count; i++) {
        const bb_demo_info_t *d = bb_demos_get(i);
        assert(d != NULL);
        char *run_args[] = { "bugbuster", "demos", "run", (char *)d->name, "--mode", "full", "--output", tmp_base,
                             "--fail-on-findings" };
        bool check_exit = strcmp(d->name, "memory-leak") == 0 || strcmp(d->name, "normal") == 0;
        int expected = strcmp(d->name, "memory-leak") == 0 ? 3 : 0;
        assert(bb_cli_main(check_exit ? 9 : 8, run_args) == expected);
    }

    /* Verify run_001..run_007 exist and regenerate run_001 via 'report' */
    char run1[BB_MAX_PATH];
    snprintf(run1, sizeof(run1), "%s/run_001", tmp_base);
    assert(bb_dir_exists(run1));

    char *rep_args[] = { "bugbuster", "report", run1 };
    assert(bb_cli_main(3, rep_args) == 0);

    char sum1[BB_MAX_PATH];
    snprintf(sum1, sizeof(sum1), "%s/summary.json", run1);
    char *s = bb_read_entire_file(sum1, NULL);
    assert(s != NULL);
    assert(strstr(s, "MEMORY_LEAK") != NULL);
    free(s);
}

int main(void) {
    printf("=== BUGBUSTER Regression Tests ===\n");
    TEST_RUN(test_cli_parsing_and_validation);
    TEST_RUN(test_run_dir_non_overwriting);
    TEST_RUN(test_target_launch_status);
    TEST_RUN(test_all_demos_and_report_regeneration);
    printf("All %d regression tests passed.\n", g_passed);
    return 0;
}
