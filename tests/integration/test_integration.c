#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "bb_analyzer.h"
#include "bb_logger.h"
#include "bb_memory.h"
#include "bb_process.h"
#include "bb_report.h"
#include "bb_tracer.h"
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

static void run_case_helper(const char *src_path, bb_mode_t mode, int timeout_sec,
                            const char *out_base,
                            bb_case_metadata_t *meta,
                            bb_event_store_t *events,
                            bb_memory_report_t *mem,
                            bb_trace_report_t *trace,
                            bb_analysis_report_t *analysis) {
    memset(meta, 0, sizeof(*meta));
    bb_strlcpy(meta->source_path, src_path, sizeof(meta->source_path));
    meta->mode = mode;
    bb_format_iso_utc(meta->started_iso, sizeof(meta->started_iso));
    assert(bb_probe_toolchain(&meta->toolchain, false) == 0);
    assert(meta->toolchain.available);
    assert(bb_allocate_run_dir(out_base, meta->run_dir, sizeof(meta->run_dir),
                               meta->case_id, sizeof(meta->case_id)) == 0);

    bb_compile_target(&meta->toolchain, src_path, meta->run_dir, mode, false, &meta->compile);
    if (meta->compile.success) {
        assert(bb_execute_target(meta->compile.binary_path, meta->run_dir, mode, timeout_sec, 0, NULL, &meta->exec) == 0);
    }

    char events_path[BB_MAX_PATH];
    char stderr_path[BB_MAX_PATH];
    snprintf(events_path, sizeof(events_path), "%s/events.jsonl", meta->run_dir);
    snprintf(stderr_path, sizeof(stderr_path), "%s/stderr.log", meta->run_dir);

    bb_event_store_init(events);
    if (bb_file_exists(events_path)) {
        assert(bb_event_store_load_jsonl(events, events_path) == 0);
    }
    char *stderr_text = bb_read_entire_file(stderr_path, NULL);

    bb_trace_report_init(trace);
    bb_tracer_analyze_events(trace, events);
    bb_memory_report_init(mem);
    bb_memory_analyze_events(mem, events, trace, meta->exec.started);

    bb_analysis_report_t raw_san;
    bb_analysis_init(&raw_san);
    if (stderr_text) bb_analyzer_parse_sanitizers(stderr_text, &raw_san);

    bb_analysis_init(analysis);
    bb_causal_investigate(analysis, &raw_san, events, mem, trace, &meta->exec, &meta->compile, mode);

    char html_path[BB_MAX_PATH];
    char sum_path[BB_MAX_PATH];
    snprintf(html_path, sizeof(html_path), "%s/report.html", meta->run_dir);
    snprintf(sum_path, sizeof(sum_path), "%s/summary.json", meta->run_dir);
    assert(bb_write_summary_json(sum_path, meta, events, mem, trace, analysis) == 0);
    assert(bb_write_html_report(html_path, meta, events, mem, trace, analysis, "", stderr_text ? stderr_text : "", "") == 0);

    free(stderr_text);
    bb_analysis_free(&raw_san);
}

static void test_compile_and_run_normal_program(void) {
    char tmp_base[] = "/tmp/bb_int_norm_XXXXXX";
    assert(mkdtemp(tmp_base) != NULL);

    char src[BB_MAX_PATH];
    assert(bb_resolve_project_path("examples/normal_program.c", src, sizeof(src)) == 0);

    bb_case_metadata_t meta;
    bb_event_store_t events;
    bb_memory_report_t mem;
    bb_trace_report_t trace;
    bb_analysis_report_t analysis;

    run_case_helper(src, BB_MODE_FULL, 10, tmp_base, &meta, &events, &mem, &trace, &analysis);
    assert(meta.compile.success);
    assert(meta.exec.exited_normally && meta.exec.exit_code == 0);
    assert(events.count >= 6);
    assert(mem.stats.total_alloc_count == 1);
    assert(mem.stats.realloc_count == 1);
    assert(mem.stats.leak_candidate_count == 0);
    assert(trace.stat_count >= 3);
    assert(analysis.confirmed_count == 0 && analysis.suspected_count == 0);
    assert(analysis.info_count == 1);

    char html_path[BB_MAX_PATH];
    snprintf(html_path, sizeof(html_path), "%s/report.html", meta.run_dir);
    assert(bb_file_exists(html_path));

    bb_analysis_free(&analysis);
    bb_memory_report_free(&mem);
    bb_trace_report_free(&trace);
    bb_event_store_free(&events);
}

static void test_detect_controlled_memory_leak(void) {
    char tmp_base[] = "/tmp/bb_int_leak_XXXXXX";
    assert(mkdtemp(tmp_base) != NULL);

    char src[BB_MAX_PATH];
    assert(bb_resolve_project_path("examples/memory_leak.c", src, sizeof(src)) == 0);

    bb_case_metadata_t meta;
    bb_event_store_t events;
    bb_memory_report_t mem;
    bb_trace_report_t trace;
    bb_analysis_report_t analysis;

    run_case_helper(src, BB_MODE_TRACKED, 10, tmp_base, &meta, &events, &mem, &trace, &analysis);
    assert(meta.compile.success);
    assert(meta.exec.exited_normally && meta.exec.exit_code == 0);
    assert(mem.stats.total_alloc_count == 2);
    assert(mem.stats.completed_alloc_count == 1);
    assert(mem.stats.leak_candidate_count == 1);
    assert(analysis.finding_count >= 1);
    assert(analysis.findings[0].category == BB_CAT_MEMORY_LEAK);
    assert(analysis.findings[0].chain_count >= 2);

    bb_analysis_free(&analysis);
    bb_memory_report_free(&mem);
    bb_trace_report_free(&trace);
    bb_event_store_free(&events);
}

static void test_detect_sanitizer_use_after_free(void) {
    char tmp_base[] = "/tmp/bb_int_uaf_XXXXXX";
    assert(mkdtemp(tmp_base) != NULL);

    char src[BB_MAX_PATH];
    assert(bb_resolve_project_path("examples/use_after_free.c", src, sizeof(src)) == 0);

    bb_case_metadata_t meta;
    bb_event_store_t events;
    bb_memory_report_t mem;
    bb_trace_report_t trace;
    bb_analysis_report_t analysis;

    run_case_helper(src, BB_MODE_FULL, 10, tmp_base, &meta, &events, &mem, &trace, &analysis);
    assert(meta.compile.success);
    if (meta.toolchain.has_asan) {
        assert(analysis.confirmed_count >= 1);
        assert(analysis.findings[0].category == BB_CAT_USE_AFTER_FREE);
        assert(analysis.findings[0].related_alloc_id >= 1);
        assert(analysis.findings[0].chain_count >= 3);
    }

    bb_analysis_free(&analysis);
    bb_memory_report_free(&mem);
    bb_trace_report_free(&trace);
    bb_event_store_free(&events);
}

static void test_timeout_crash_and_compiler_error(void) {
    char tmp_base[] = "/tmp/bb_int_edge_XXXXXX";
    assert(mkdtemp(tmp_base) != NULL);

    /* 1. Timeout handling */
    char loop_src[BB_MAX_PATH];
    snprintf(loop_src, sizeof(loop_src), "%s/loop.c", tmp_base);
    FILE *fp = fopen(loop_src, "w");
    assert(fp != NULL);
    fputs("#include \"bb_runtime.h\"\nint main(void){ while(1){} return 0; }\n", fp);
    fclose(fp);

    bb_case_metadata_t meta;
    bb_event_store_t events;
    bb_memory_report_t mem;
    bb_trace_report_t trace;
    bb_analysis_report_t analysis;

    run_case_helper(loop_src, BB_MODE_TRACKED, 1, tmp_base, &meta, &events, &mem, &trace, &analysis);
    assert(meta.compile.success);
    assert(meta.exec.timed_out);
    assert(analysis.confirmed_count >= 1 && analysis.findings[0].category == BB_CAT_TIMEOUT);
    bb_analysis_free(&analysis);
    bb_memory_report_free(&mem);
    bb_trace_report_free(&trace);
    bb_event_store_free(&events);

    /* 2. Signal termination in tracked mode */
    char sig_src[BB_MAX_PATH];
    snprintf(sig_src, sizeof(sig_src), "%s/crash.c", tmp_base);
    fp = fopen(sig_src, "w");
    assert(fp != NULL);
    fputs("#include <signal.h>\nint main(void){ raise(SIGSEGV); return 0; }\n", fp);
    fclose(fp);

    run_case_helper(sig_src, BB_MODE_TRACKED, 5, tmp_base, &meta, &events, &mem, &trace, &analysis);
    assert(meta.compile.success);
    assert(meta.exec.signaled);
    assert(analysis.confirmed_count >= 1 && analysis.findings[0].category == BB_CAT_PROCESS_CRASH);
    bb_analysis_free(&analysis);
    bb_memory_report_free(&mem);
    bb_trace_report_free(&trace);
    bb_event_store_free(&events);

    /* 3. Compiler error handling */
    char bad_src[BB_MAX_PATH];
    snprintf(bad_src, sizeof(bad_src), "%s/bad.c", tmp_base);
    fp = fopen(bad_src, "w");
    assert(fp != NULL);
    fputs("int main(void) { undeclared_symbol = 5; return 0; }\n", fp);
    fclose(fp);

    run_case_helper(bad_src, BB_MODE_FULL, 5, tmp_base, &meta, &events, &mem, &trace, &analysis);
    assert(!meta.compile.success);
    assert(analysis.confirmed_count == 1 && analysis.findings[0].category == BB_CAT_BUILD_ERROR);
    bb_analysis_free(&analysis);
    bb_memory_report_free(&mem);
    bb_trace_report_free(&trace);
    bb_event_store_free(&events);
}

int main(void) {
    printf("=== BUGBUSTER Integration Tests ===\n");
    TEST_RUN(test_compile_and_run_normal_program);
    TEST_RUN(test_detect_controlled_memory_leak);
    TEST_RUN(test_detect_sanitizer_use_after_free);
    TEST_RUN(test_timeout_crash_and_compiler_error);
    printf("All %d integration tests passed.\n", g_passed);
    return 0;
}
