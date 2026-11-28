#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "bb_analyzer.h"
#include "bb_logger.h"
#include "bb_memory.h"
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

static void test_event_serialization_and_parsing(void) {
    bb_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.seq_id = 42;
    evt.timestamp_ns = 1234567;
    evt.type = BB_EVT_ALLOCATION;
    bb_strlcpy(evt.func_name, "create_user", sizeof(evt.func_name));
    evt.alloc_id = 7;
    evt.ptr_addr = 0x600000012340ULL;
    evt.size = 64;
    bb_strlcpy(evt.file, "src/user\"test.c", sizeof(evt.file));
    evt.line = 99;
    bb_strlcpy(evt.category, "malloc", sizeof(evt.category));
    bb_strlcpy(evt.message, "line1\nline2", sizeof(evt.message));

    char json_line[2048];
    assert(bb_event_format_json_line(&evt, json_line, sizeof(json_line)) == 0);
    assert(strstr(json_line, "\"type\":\"ALLOCATION\"") != NULL);
    assert(strstr(json_line, "\\\"test.c") != NULL);
    assert(strstr(json_line, "line1\\nline2") != NULL);

    bb_event_t parsed;
    assert(bb_event_parse_json_line(json_line, &parsed) == 0);
    assert(parsed.seq_id == 42);
    assert(parsed.timestamp_ns == 1234567);
    assert(parsed.type == BB_EVT_ALLOCATION);
    assert(strcmp(parsed.func_name, "create_user") == 0);
    assert(parsed.alloc_id == 7);
    assert(parsed.ptr_addr == 0x600000012340ULL);
    assert(parsed.size == 64);
    assert(strcmp(parsed.file, "src/user\"test.c") == 0);
    assert(parsed.line == 99);
    assert(strcmp(parsed.message, "line1\nline2") == 0);

    /* Malformed lines should be rejected cleanly */
    assert(bb_event_parse_json_line("not json", &parsed) != 0);
    assert(bb_event_parse_json_line("{\"seq\":1}", &parsed) != 0);
}

static void test_memory_registry_lifecycle_and_realloc(void) {
    bb_event_store_t store;
    bb_event_store_init(&store);

    bb_event_t e;
    memset(&e, 0, sizeof(e));

    /* Function enter main -> alloc #1 -> realloc #1 -> alloc #2 -> free #1 (leak #2) */
    e.seq_id = 1; e.timestamp_ns = 1000; e.type = BB_EVT_FUNCTION_ENTER;
    bb_strlcpy(e.func_name, "main", sizeof(e.func_name)); e.func_addr = 0x1000;
    assert(bb_event_store_push(&store, &e) == 0);

    memset(&e, 0, sizeof(e));
    e.seq_id = 2; e.timestamp_ns = 2000; e.type = BB_EVT_ALLOCATION;
    e.alloc_id = 1; e.ptr_addr = 0x2000; e.size = 32;
    bb_strlcpy(e.func_name, "main", sizeof(e.func_name));
    bb_strlcpy(e.file, "app.c", sizeof(e.file)); e.line = 10;
    assert(bb_event_store_push(&store, &e) == 0);

    /* Realloc grows 32 -> 128 and moves 0x2000 -> 0x3000 */
    memset(&e, 0, sizeof(e));
    e.seq_id = 3; e.timestamp_ns = 3000; e.type = BB_EVT_REALLOCATION;
    e.alloc_id = 1; e.old_ptr_addr = 0x2000; e.ptr_addr = 0x3000;
    e.old_size = 32; e.size = 128;
    bb_strlcpy(e.func_name, "main", sizeof(e.func_name));
    bb_strlcpy(e.file, "app.c", sizeof(e.file)); e.line = 15;
    assert(bb_event_store_push(&store, &e) == 0);

    /* Realloc failure preserves active 128-byte block */
    memset(&e, 0, sizeof(e));
    e.seq_id = 4; e.timestamp_ns = 3500; e.type = BB_EVT_MEMORY_WARNING;
    e.alloc_id = 1; e.ptr_addr = 0x3000;
    bb_strlcpy(e.category, "realloc_failed", sizeof(e.category));
    bb_strlcpy(e.message, "OOM", sizeof(e.message));
    assert(bb_event_store_push(&store, &e) == 0);

    /* Second allocation (leaked) */
    memset(&e, 0, sizeof(e));
    e.seq_id = 5; e.timestamp_ns = 4000; e.type = BB_EVT_ALLOCATION;
    e.alloc_id = 2; e.ptr_addr = 0x4000; e.size = 64;
    bb_strlcpy(e.func_name, "helper", sizeof(e.func_name));
    bb_strlcpy(e.file, "app.c", sizeof(e.file)); e.line = 22;
    assert(bb_event_store_push(&store, &e) == 0);

    /* Free alloc #1 */
    memset(&e, 0, sizeof(e));
    e.seq_id = 6; e.timestamp_ns = 7000; e.type = BB_EVT_DEALLOCATION;
    e.alloc_id = 1; e.ptr_addr = 0x3000; e.size = 128;
    bb_strlcpy(e.func_name, "main", sizeof(e.func_name));
    bb_strlcpy(e.file, "app.c", sizeof(e.file)); e.line = 30;
    assert(bb_event_store_push(&store, &e) == 0);

    memset(&e, 0, sizeof(e));
    e.seq_id = 7; e.timestamp_ns = 8000; e.type = BB_EVT_FUNCTION_EXIT;
    bb_strlcpy(e.func_name, "main", sizeof(e.func_name)); e.func_addr = 0x1000;
    assert(bb_event_store_push(&store, &e) == 0);

    bb_trace_report_t trace;
    bb_trace_report_init(&trace);
    assert(bb_tracer_analyze_events(&trace, &store) == 0);
    assert(trace.node_count == 1);
    assert(trace.nodes[0].duration_ns == 7000);
    assert(trace.nodes[0].alloc_count == 2);

    bb_memory_report_t mem;
    bb_memory_report_init(&mem);
    assert(bb_memory_analyze_events(&mem, &store, &trace, true) == 0);

    assert(mem.record_count == 2);
    assert(mem.stats.total_alloc_count == 2);
    assert(mem.stats.realloc_count == 1);
    assert(mem.stats.peak_allocated_bytes == 192); /* 128 + 64 */
    assert(mem.stats.current_allocated_bytes == 64);
    assert(mem.stats.leak_candidate_count == 1);
    assert(mem.stats.leak_candidate_bytes == 64);
    assert(mem.stats.completed_alloc_count == 1);
    assert(mem.stats.min_lifetime_ns == 5000); /* 7000 - 2000 */
    assert(mem.warning_count == 1);

    const bb_alloc_record_t *r1 = bb_memory_find_by_id(&mem, 1);
    assert(r1 != NULL && r1->status == BB_ALLOC_FREED && r1->address == 0x3000 && r1->realloc_count == 1);
    const bb_alloc_record_t *r2 = bb_memory_find_by_addr(&mem, 0x4010); /* interior pointer lookup */
    assert(r2 != NULL && r2->alloc_id == 2 && r2->status == BB_ALLOC_LEAK_SUSPECT);

    bb_memory_report_free(&mem);
    bb_trace_report_free(&trace);
    bb_event_store_free(&store);
}

static void test_sanitizer_parsing_and_causal_correlation(void) {
    const char *asan_stderr =
        "=================================================================\n"
        "==1234==ERROR: AddressSanitizer: heap-use-after-free on address 0x603000000104 at pc 0x1040 bp 0x16f0 sp 0x16ef\n"
        "READ of size 4 at 0x603000000104 thread T0\n"
        "    #0 0x1040 in audit_user examples/use_after_free.c:45:10\n"
        "    #1 0x1080 in main examples/use_after_free.c:55:12\n"
        "0x603000000104 is located 4 bytes inside of 36-byte region [0x603000000100,0x603000000124)\n"
        "freed by thread T0 here:\n"
        "    #0 0x2000 in wrap_free libclang_rt.asan.dylib\n"
        "    #1 0x1020 in delete_user examples/use_after_free.c:39:5\n"
        "previously allocated by thread T0 here:\n"
        "    #0 0x2010 in wrap_malloc libclang_rt.asan.dylib\n"
        "    #1 0x1010 in create_user examples/use_after_free.c:30:27\n"
        "SUMMARY: AddressSanitizer: heap-use-after-free examples/use_after_free.c:45:10 in audit_user\n";

    bb_analysis_report_t raw_san;
    bb_analysis_init(&raw_san);
    assert(bb_analyzer_parse_sanitizers(asan_stderr, &raw_san) == 0);
    assert(raw_san.finding_count == 1);
    assert(raw_san.findings[0].category == BB_CAT_USE_AFTER_FREE);
    assert(raw_san.findings[0].confidence == BB_CONF_CONFIRMED);
    assert(raw_san.findings[0].target_addr == 0x603000000104ULL);
    assert(strcmp(raw_san.findings[0].function_name, "audit_user") == 0);
    assert(raw_san.findings[0].source_line == 45);

    /* Correlate with a tracked allocation at [0x603000000100, +36) */
    bb_event_store_t store;
    bb_event_store_init(&store);
    bb_event_t e;
    memset(&e, 0, sizeof(e));
    e.seq_id = 1; e.timestamp_ns = 100; e.type = BB_EVT_ALLOCATION;
    e.alloc_id = 12; e.ptr_addr = 0x603000000100ULL; e.size = 36;
    bb_strlcpy(e.func_name, "create_user", sizeof(e.func_name));
    bb_strlcpy(e.file, "examples/use_after_free.c", sizeof(e.file)); e.line = 30;
    bb_event_store_push(&store, &e);

    memset(&e, 0, sizeof(e));
    e.seq_id = 2; e.timestamp_ns = 200; e.type = BB_EVT_DEALLOCATION;
    e.alloc_id = 12; e.ptr_addr = 0x603000000100ULL; e.size = 36;
    bb_strlcpy(e.func_name, "delete_user", sizeof(e.func_name));
    bb_strlcpy(e.file, "examples/use_after_free.c", sizeof(e.file)); e.line = 39;
    bb_event_store_push(&store, &e);

    bb_trace_report_t trace;
    bb_trace_report_init(&trace);
    bb_memory_report_t mem;
    bb_memory_report_init(&mem);
    bb_memory_analyze_events(&mem, &store, &trace, false);

    bb_exec_result_t exec_res;
    memset(&exec_res, 0, sizeof(exec_res));
    exec_res.started = true;
    exec_res.signaled = true;
    exec_res.term_signal = 6;

    bb_compile_result_t comp_res;
    memset(&comp_res, 0, sizeof(comp_res));
    comp_res.success = true;

    bb_analysis_report_t analysis;
    bb_analysis_init(&analysis);
    assert(bb_causal_investigate(&analysis, &raw_san, &store, &mem, &trace, &exec_res, &comp_res, BB_MODE_FULL) == 0);
    assert(analysis.finding_count == 1);
    assert(analysis.confirmed_count == 1);
    assert(analysis.findings[0].related_alloc_id == 12);
    assert(analysis.findings[0].chain_count >= 3); /* ALLOC + FREE + FAULT */

    bb_analysis_free(&analysis);
    bb_memory_report_free(&mem);
    bb_trace_report_free(&trace);
    bb_event_store_free(&store);
    bb_analysis_free(&raw_san);
}

static void test_report_generation(void) {
    char tmp_dir[] = "/tmp/bb_unit_rep_XXXXXX";
    assert(mkdtemp(tmp_dir) != NULL);

    char sum_path[BB_MAX_PATH];
    char html_path[BB_MAX_PATH];
    snprintf(sum_path, sizeof(sum_path), "%s/summary.json", tmp_dir);
    snprintf(html_path, sizeof(html_path), "%s/report.html", tmp_dir);

    bb_case_metadata_t meta;
    memset(&meta, 0, sizeof(meta));
    bb_strlcpy(meta.case_id, "run_test", sizeof(meta.case_id));
    bb_strlcpy(meta.source_path, "sample.c", sizeof(meta.source_path));
    bb_strlcpy(meta.run_dir, tmp_dir, sizeof(meta.run_dir));
    meta.mode = BB_MODE_FULL;
    meta.compile.success = true;
    meta.exec.started = true;
    meta.exec.exited_normally = true;

    bb_event_store_t events;
    bb_event_store_init(&events);
    bb_trace_report_t trace;
    bb_trace_report_init(&trace);
    bb_memory_report_t mem;
    bb_memory_report_init(&mem);
    bb_analysis_report_t analysis;
    bb_analysis_init(&analysis);
    bb_causal_investigate(&analysis, NULL, &events, &mem, &trace, &meta.exec, &meta.compile, BB_MODE_FULL);

    assert(bb_write_summary_json(sum_path, &meta, &events, &mem, &trace, &analysis) == 0);
    assert(bb_write_html_report(html_path, &meta, &events, &mem, &trace, &analysis,
                                "hello</script><script>alert(1)</script>", "", "") == 0);

    size_t slen = 0, hlen = 0;
    char *sbuf = bb_read_entire_file(sum_path, &slen);
    char *hbuf = bb_read_entire_file(html_path, &hlen);
    assert(sbuf != NULL && slen > 50);
    assert(hbuf != NULL && hlen > 500);
    assert(strstr(sbuf, "\"case_id\": \"run_test\"") != NULL);
    assert(strstr(hbuf, "BUGBUSTER") != NULL);
    assert(strstr(hbuf, "</script><script>alert(1)") == NULL); /* Must be escaped */

    free(sbuf);
    free(hbuf);
    unlink(sum_path);
    unlink(html_path);
    rmdir(tmp_dir);

    bb_analysis_free(&analysis);
    bb_memory_report_free(&mem);
    bb_trace_report_free(&trace);
    bb_event_store_free(&events);
}

int main(void) {
    printf("=== BUGBUSTER Unit Tests ===\n");
    TEST_RUN(test_event_serialization_and_parsing);
    TEST_RUN(test_memory_registry_lifecycle_and_realloc);
    TEST_RUN(test_sanitizer_parsing_and_causal_correlation);
    TEST_RUN(test_report_generation);
    printf("All %d unit tests passed.\n", g_passed);
    return 0;
}
