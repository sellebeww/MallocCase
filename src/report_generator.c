#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "bb_report.h"
#include "bugbuster.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int bb_save_case_metadata(const bb_case_metadata_t *meta, const char *path) {
    if (!meta || !path) return -1;
    FILE *fp = fopen(path, "w");
    if (!fp) return -1;
    fprintf(fp, "case_id=%s\n", meta->case_id);
    fprintf(fp, "source_path=%s\n", meta->source_path);
    fprintf(fp, "run_dir=%s\n", meta->run_dir);
    fprintf(fp, "started_iso=%s\n", meta->started_iso);
    fprintf(fp, "mode=%d\n", (int)meta->mode);
    fprintf(fp, "compiler_path=%s\n", meta->toolchain.compiler_path);
    fprintf(fp, "compiler_id=%s\n", meta->toolchain.compiler_id);
    fprintf(fp, "compiler_version=%s\n", meta->toolchain.compiler_version);
    fprintf(fp, "platform=%s\n", meta->toolchain.platform);
    fprintf(fp, "has_asan=%d\n", meta->toolchain.has_asan ? 1 : 0);
    fprintf(fp, "has_ubsan=%d\n", meta->toolchain.has_ubsan ? 1 : 0);
    fprintf(fp, "has_lsan=%d\n", meta->toolchain.has_lsan ? 1 : 0);
    fprintf(fp, "has_finstrument=%d\n", meta->toolchain.has_finstrument ? 1 : 0);
    fprintf(fp, "compile_success=%d\n", meta->compile.success ? 1 : 0);
    fprintf(fp, "compile_exit=%d\n", meta->compile.exit_code);
    fprintf(fp, "compile_cmd=%s\n", meta->compile.command_line);
    fprintf(fp, "exec_started=%d\n", meta->exec.started ? 1 : 0);
    fprintf(fp, "exec_exited=%d\n", meta->exec.exited_normally ? 1 : 0);
    fprintf(fp, "exec_signaled=%d\n", meta->exec.signaled ? 1 : 0);
    fprintf(fp, "exec_timed_out=%d\n", meta->exec.timed_out ? 1 : 0);
    fprintf(fp, "exec_exit_code=%d\n", meta->exec.exit_code);
    fprintf(fp, "exec_term_signal=%d\n", meta->exec.term_signal);
    fprintf(fp, "exec_harness_error=%d\n", meta->exec.harness_error);
    fprintf(fp, "exec_duration_ns=%llu\n", (unsigned long long)meta->exec.duration_ns);
    return fclose(fp) == 0 ? 0 : -1;
}

int bb_load_case_metadata(bb_case_metadata_t *meta, const char *path) {
    if (!meta || !path) return -1;
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    memset(meta, 0, sizeof(*meta));
    bool have_compile_status = false;
    bool have_exec_status = false;

    char line[BB_MAX_PATH + 2048];
    while (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *k = line;
        const char *v = eq + 1;

        if (strcmp(k, "case_id") == 0) bb_strlcpy(meta->case_id, v, sizeof(meta->case_id));
        else if (strcmp(k, "source_path") == 0) bb_strlcpy(meta->source_path, v, sizeof(meta->source_path));
        else if (strcmp(k, "run_dir") == 0) bb_strlcpy(meta->run_dir, v, sizeof(meta->run_dir));
        else if (strcmp(k, "started_iso") == 0) bb_strlcpy(meta->started_iso, v, sizeof(meta->started_iso));
        else if (strcmp(k, "mode") == 0 && v[0] >= '0' && v[0] <= '2' && v[1] == '\0') {
            meta->mode = (bb_mode_t)(v[0] - '0');
        }
        else if (strcmp(k, "compiler_path") == 0) bb_strlcpy(meta->toolchain.compiler_path, v, sizeof(meta->toolchain.compiler_path));
        else if (strcmp(k, "compiler_id") == 0) bb_strlcpy(meta->toolchain.compiler_id, v, sizeof(meta->toolchain.compiler_id));
        else if (strcmp(k, "compiler_version") == 0) bb_strlcpy(meta->toolchain.compiler_version, v, sizeof(meta->toolchain.compiler_version));
        else if (strcmp(k, "platform") == 0) bb_strlcpy(meta->toolchain.platform, v, sizeof(meta->toolchain.platform));
        else if (strcmp(k, "has_asan") == 0) meta->toolchain.has_asan = atoi(v) != 0;
        else if (strcmp(k, "has_ubsan") == 0) meta->toolchain.has_ubsan = atoi(v) != 0;
        else if (strcmp(k, "has_lsan") == 0) meta->toolchain.has_lsan = atoi(v) != 0;
        else if (strcmp(k, "has_finstrument") == 0) meta->toolchain.has_finstrument = atoi(v) != 0;
        else if (strcmp(k, "compile_success") == 0) {
            have_compile_status = strcmp(v, "0") == 0 || strcmp(v, "1") == 0;
            meta->compile.success = strcmp(v, "1") == 0;
        }
        else if (strcmp(k, "compile_exit") == 0) meta->compile.exit_code = atoi(v);
        else if (strcmp(k, "compile_cmd") == 0) bb_strlcpy(meta->compile.command_line, v, sizeof(meta->compile.command_line));
        else if (strcmp(k, "exec_started") == 0) {
            have_exec_status = strcmp(v, "0") == 0 || strcmp(v, "1") == 0;
            meta->exec.started = strcmp(v, "1") == 0;
        }
        else if (strcmp(k, "exec_exited") == 0) meta->exec.exited_normally = atoi(v) != 0;
        else if (strcmp(k, "exec_signaled") == 0) meta->exec.signaled = atoi(v) != 0;
        else if (strcmp(k, "exec_timed_out") == 0) meta->exec.timed_out = atoi(v) != 0;
        else if (strcmp(k, "exec_exit_code") == 0) meta->exec.exit_code = atoi(v);
        else if (strcmp(k, "exec_term_signal") == 0) meta->exec.term_signal = atoi(v);
        else if (strcmp(k, "exec_harness_error") == 0) meta->exec.harness_error = atoi(v);
        else if (strcmp(k, "exec_duration_ns") == 0) meta->exec.duration_ns = (uint64_t)strtoull(v, NULL, 10);
    }
    bool valid = !ferror(fp) && meta->case_id[0] && meta->source_path[0] &&
                 have_compile_status && have_exec_status;
    fclose(fp);
    return valid ? 0 : -1;
}

static void write_script_safe_json_str(FILE *fp, const char *str) {
    fputc('"', fp);
    if (str) {
        for (const unsigned char *p = (const unsigned char *)str; *p; p++) {
            unsigned char c = *p;
            switch (c) {
                case '"':  fputs("\\\"", fp); break;
                case '\\': fputs("\\\\", fp); break;
                case '\b': fputs("\\b", fp); break;
                case '\f': fputs("\\f", fp); break;
                case '\n': fputs("\\n", fp); break;
                case '\r': fputs("\\r", fp); break;
                case '\t': fputs("\\t", fp); break;
                case '<':  fputs("\\u003c", fp); break;
                case '>':  fputs("\\u003e", fp); break;
                default:
                    if (c < 0x20) fprintf(fp, "\\u%04x", (unsigned int)c);
                    else fputc((int)c, fp);
                    break;
            }
        }
    }
    fputc('"', fp);
}

static void write_case_json_body(FILE *fp,
                                 const bb_case_metadata_t *meta,
                                 const bb_event_store_t *events,
                                 const bb_memory_report_t *mem,
                                 const bb_trace_report_t *trace,
                                 const bb_analysis_report_t *analysis,
                                 bool include_details,
                                 const char *stdout_text,
                                 const char *stderr_text,
                                 const char *build_text) {
    const char *status_str = "UNKNOWN";
    if (!meta->compile.success) status_str = "BUILD_FAILED";
    else if (meta->exec.harness_error) status_str = "EXECUTION_ERROR";
    else if (meta->exec.timed_out) status_str = "TIMED_OUT";
    else if (meta->exec.signaled) status_str = "SIGNALED";
    else if (meta->exec.exited_normally) status_str = meta->exec.exit_code == 0 ? "EXITED_OK" : "EXITED_NONZERO";

    fprintf(fp, "{\n");
    fprintf(fp, "  \"case_id\": "); write_script_safe_json_str(fp, meta->case_id); fprintf(fp, ",\n");
    fprintf(fp, "  \"source_path\": "); write_script_safe_json_str(fp, meta->source_path); fprintf(fp, ",\n");
    fprintf(fp, "  \"run_dir\": "); write_script_safe_json_str(fp, meta->run_dir); fprintf(fp, ",\n");
    fprintf(fp, "  \"started_utc\": "); write_script_safe_json_str(fp, meta->started_iso); fprintf(fp, ",\n");
    fprintf(fp, "  \"mode\": "); write_script_safe_json_str(fp, bb_mode_to_str(meta->mode)); fprintf(fp, ",\n");
    fprintf(fp, "  \"status\": \"%s\",\n", status_str);

    fprintf(fp, "  \"compiler\": {\n");
    fprintf(fp, "    \"path\": "); write_script_safe_json_str(fp, meta->toolchain.compiler_path); fprintf(fp, ",\n");
    fprintf(fp, "    \"version\": "); write_script_safe_json_str(fp, meta->toolchain.compiler_version); fprintf(fp, ",\n");
    fprintf(fp, "    \"platform\": "); write_script_safe_json_str(fp, meta->toolchain.platform); fprintf(fp, ",\n");
    fprintf(fp, "    \"has_asan\": %s, \"has_ubsan\": %s, \"has_lsan\": %s, \"has_finstrument\": %s,\n",
            meta->toolchain.has_asan ? "true" : "false",
            meta->toolchain.has_ubsan ? "true" : "false",
            meta->toolchain.has_lsan ? "true" : "false",
            meta->toolchain.has_finstrument ? "true" : "false");
    fprintf(fp, "    \"compile_success\": %s, \"compile_exit\": %d,\n",
            meta->compile.success ? "true" : "false", meta->compile.exit_code);
    fprintf(fp, "    \"command\": "); write_script_safe_json_str(fp, meta->compile.command_line); fprintf(fp, "\n");
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"execution\": {\n");
    fprintf(fp, "    \"started\": %s, \"exited_normally\": %s, \"signaled\": %s, \"timed_out\": %s,\n",
            meta->exec.started ? "true" : "false",
            meta->exec.exited_normally ? "true" : "false",
            meta->exec.signaled ? "true" : "false",
            meta->exec.timed_out ? "true" : "false");
    if (meta->exec.harness_error) {
        fputs("    \"error\": ", fp);
        write_script_safe_json_str(fp, strerror(meta->exec.harness_error));
        fputs(",\n", fp);
    }
    fprintf(fp, "    \"exit_code\": %d, \"term_signal\": %d, \"duration_ms\": %.3f\n",
            meta->exec.exit_code, meta->exec.term_signal, (double)meta->exec.duration_ns / 1e6);
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"events_summary\": { \"total_events\": %zu, \"parse_errors\": %zu },\n",
            events ? events->count : 0, events ? events->parse_errors : 0);

    fprintf(fp, "  \"memory_stats\": {\n");
    fprintf(fp, "    \"total_allocated_bytes\": %llu,\n", (unsigned long long)(mem ? mem->stats.total_allocated_bytes : 0));
    fprintf(fp, "    \"total_freed_bytes\": %llu,\n", (unsigned long long)(mem ? mem->stats.total_freed_bytes : 0));
    fprintf(fp, "    \"current_allocated_bytes\": %llu,\n", (unsigned long long)(mem ? mem->stats.current_allocated_bytes : 0));
    fprintf(fp, "    \"peak_allocated_bytes\": %llu,\n", (unsigned long long)(mem ? mem->stats.peak_allocated_bytes : 0));
    fprintf(fp, "    \"total_alloc_count\": %llu,\n", (unsigned long long)(mem ? mem->stats.total_alloc_count : 0));
    fprintf(fp, "    \"active_alloc_count\": %llu,\n", (unsigned long long)(mem ? mem->stats.active_alloc_count : 0));
    fprintf(fp, "    \"completed_alloc_count\": %llu,\n", (unsigned long long)(mem ? mem->stats.completed_alloc_count : 0));
    fprintf(fp, "    \"realloc_count\": %llu,\n", (unsigned long long)(mem ? mem->stats.realloc_count : 0));
    fprintf(fp, "    \"leak_candidate_count\": %llu,\n", (unsigned long long)(mem ? mem->stats.leak_candidate_count : 0));
    fprintf(fp, "    \"leak_candidate_bytes\": %llu,\n", (unsigned long long)(mem ? mem->stats.leak_candidate_bytes : 0));
    fprintf(fp, "    \"warning_count\": %llu,\n", (unsigned long long)(mem ? mem->stats.warning_count : 0));
    fprintf(fp, "    \"min_lifetime_ns\": %llu,\n", (unsigned long long)(mem ? mem->stats.min_lifetime_ns : 0));
    fprintf(fp, "    \"max_lifetime_ns\": %llu,\n", (unsigned long long)(mem ? mem->stats.max_lifetime_ns : 0));
    fprintf(fp, "    \"avg_lifetime_ns\": %llu\n", (unsigned long long)(mem ? mem->stats.avg_lifetime_ns : 0));
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"trace_stats\": {\n");
    fprintf(fp, "    \"call_node_count\": %zu, \"function_count\": %zu, \"max_depth\": %u, \"unclosed_frames\": %u, \"truncated\": %s\n",
            trace ? trace->node_count : 0, trace ? trace->stat_count : 0,
            trace ? trace->max_depth : 0, trace ? trace->unclosed_frames : 0,
            (trace && trace->truncated_events) ? "true" : "false");
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"findings_summary\": { \"total\": %zu, \"confirmed\": %zu, \"suspected\": %zu, \"informational\": %zu },\n",
            analysis ? analysis->finding_count : 0,
            analysis ? analysis->confirmed_count : 0,
            analysis ? analysis->suspected_count : 0,
            analysis ? analysis->info_count : 0);

    fprintf(fp, "  \"findings\": [\n");
    if (analysis) {
        for (size_t i = 0; i < analysis->finding_count; i++) {
            const bb_finding_t *f = &analysis->findings[i];
            fprintf(fp, "    {\n");
            fprintf(fp, "      \"id\": %llu,\n", (unsigned long long)f->finding_id);
            fprintf(fp, "      \"category\": \"%s\",\n", bb_category_to_str(f->category));
            fprintf(fp, "      \"severity\": \"%s\",\n", bb_severity_to_str(f->severity));
            fprintf(fp, "      \"confidence\": \"%s\",\n", bb_confidence_to_str(f->confidence));
            fprintf(fp, "      \"title\": "); write_script_safe_json_str(fp, f->title); fprintf(fp, ",\n");
            fprintf(fp, "      \"file\": "); write_script_safe_json_str(fp, f->source_file); fprintf(fp, ",\n");
            fprintf(fp, "      \"line\": %d,\n", f->source_line);
            fprintf(fp, "      \"function\": "); write_script_safe_json_str(fp, f->function_name); fprintf(fp, ",\n");
            fprintf(fp, "      \"related_alloc_id\": %llu,\n", (unsigned long long)f->related_alloc_id);
            fprintf(fp, "      \"target_addr\": \"0x%llx\",\n", (unsigned long long)f->target_addr);
            fprintf(fp, "      \"confidence_reason\": "); write_script_safe_json_str(fp, f->confidence_reason); fprintf(fp, ",\n");
            fprintf(fp, "      \"evidence\": "); write_script_safe_json_str(fp, f->evidence); fprintf(fp, ",\n");
            fprintf(fp, "      \"explanation\": "); write_script_safe_json_str(fp, f->explanation); fprintf(fp, ",\n");
            fprintf(fp, "      \"remediation\": "); write_script_safe_json_str(fp, f->remediation); fprintf(fp, ",\n");
            fprintf(fp, "      \"causal_chain\": [\n");
            for (size_t s = 0; s < f->chain_count; s++) {
                fprintf(fp, "        {\"step\": %u, \"seq\": %llu, \"ts_ns\": %llu, \"tag\": ",
                        f->chain[s].step_num,
                        (unsigned long long)f->chain[s].event_seq,
                        (unsigned long long)f->chain[s].timestamp_ns);
                write_script_safe_json_str(fp, f->chain[s].tag);
                fprintf(fp, ", \"summary\": ");
                write_script_safe_json_str(fp, f->chain[s].summary);
                fprintf(fp, "}%s\n", (s + 1 < f->chain_count) ? "," : "");
            }
            fprintf(fp, "      ]\n");
            fprintf(fp, "    }%s\n", (i + 1 < analysis->finding_count) ? "," : "");
        }
    }
    fprintf(fp, "  ],\n");

    fprintf(fp, "  \"detection_limitations\": [\n");
    fprintf(fp, "    \"Explicit BB_MALLOC/BB_CALLOC/BB_REALLOC/BB_FREE macros only track allocations routed through those macros; ordinary malloc() calls inside uninstrumented libraries are observed only by external sanitizers.\",\n");
    fprintf(fp, "    \"Function tracing (-finstrument-functions) constructs a logical call tree and timing profile, not physical stack frame byte consumption.\",\n");
    if (!meta->toolchain.has_lsan) {
        fprintf(fp, "    \"LeakSanitizer is not supported on this platform/compiler target; leak candidates rely on explicit BB_* registry tracking.\",\n");
    }
    fprintf(fp, "    \"Dynamic analysis inspects only code paths executed during the recorded run.\"\n");
    fprintf(fp, "  ]");

    if (include_details) {
        fprintf(fp, ",\n  \"allocations\": [\n");
        if (mem) {
            size_t max_rec = mem->record_count > 2000 ? 2000 : mem->record_count;
            for (size_t i = 0; i < max_rec; i++) {
                const bb_alloc_record_t *r = &mem->records[i];
                fprintf(fp,
                        "    {\"id\":%llu,\"addr\":\"0x%llx\",\"size\":%llu,\"initial_size\":%llu,"
                        "\"status\":\"%s\",\"file\":",
                        (unsigned long long)r->alloc_id,
                        (unsigned long long)r->address,
                        (unsigned long long)r->size,
                        (unsigned long long)r->initial_size,
                        bb_alloc_status_to_str(r->status));
                write_script_safe_json_str(fp, r->file);
                fprintf(fp, ",\"line\":%d,\"func\":", r->line);
                write_script_safe_json_str(fp, r->func);
                fprintf(fp, ",\"alloc_ts_ns\":%llu,\"free_ts_ns\":%llu,\"lifetime_ns\":%llu,"
                            "\"realloc_count\":%u,\"freed_file\":",
                        (unsigned long long)r->alloc_ts_ns,
                        (unsigned long long)r->free_ts_ns,
                        (unsigned long long)r->lifetime_ns,
                        r->realloc_count);
                write_script_safe_json_str(fp, r->freed_file);
                fprintf(fp, ",\"freed_line\":%d,\"freed_func\":", r->freed_line);
                write_script_safe_json_str(fp, r->freed_func);
                fprintf(fp, ",\"call_path\":");
                write_script_safe_json_str(fp, r->call_path);
                fprintf(fp, "}%s\n", (i + 1 < max_rec) ? "," : "");
            }
        }
        fprintf(fp, "  ],\n");

        fprintf(fp, "  \"call_nodes\": [\n");
        if (trace) {
            size_t max_nodes = trace->node_count > 3000 ? 3000 : trace->node_count;
            for (size_t i = 0; i < max_nodes; i++) {
                const bb_call_node_t *n = &trace->nodes[i];
                fprintf(fp,
                        "    {\"id\":%d,\"parent_id\":%d,\"depth\":%u,\"func\":",
                        n->node_id, n->parent_id, n->depth);
                write_script_safe_json_str(fp, n->func_name);
                fprintf(fp, ",\"enter_seq\":%llu,\"exit_seq\":%llu,\"enter_ts_ns\":%llu,"
                            "\"exit_ts_ns\":%llu,\"duration_ns\":%llu,\"closed\":%s,\"alloc_count\":%u}%s\n",
                        (unsigned long long)n->enter_seq,
                        (unsigned long long)n->exit_seq,
                        (unsigned long long)n->enter_ts_ns,
                        (unsigned long long)n->exit_ts_ns,
                        (unsigned long long)n->duration_ns,
                        n->closed ? "true" : "false",
                        n->alloc_count,
                        (i + 1 < max_nodes) ? "," : "");
            }
        }
        fprintf(fp, "  ],\n");

        fprintf(fp, "  \"func_stats\": [\n");
        if (trace) {
            for (size_t i = 0; i < trace->stat_count; i++) {
                const bb_func_stat_t *s = &trace->stats[i];
                fprintf(fp, "    {\"func\":");
                write_script_safe_json_str(fp, s->func_name);
                fprintf(fp, ",\"calls\":%llu,\"total_ns\":%llu,\"min_ns\":%llu,\"max_ns\":%llu,\"allocs\":%u}%s\n",
                        (unsigned long long)s->call_count,
                        (unsigned long long)s->total_duration_ns,
                        (unsigned long long)s->min_duration_ns,
                        (unsigned long long)s->max_duration_ns,
                        s->alloc_count,
                        (i + 1 < trace->stat_count) ? "," : "");
            }
        }
        fprintf(fp, "  ],\n");

        fprintf(fp, "  \"events\": [\n");
        if (events) {
            size_t max_ev = events->count > 3000 ? 3000 : events->count;
            for (size_t i = 0; i < max_ev; i++) {
                const bb_event_t *e = &events->items[i];
                fprintf(fp,
                        "    {\"seq\":%llu,\"ts_ns\":%llu,\"type\":\"%s\",\"func\":",
                        (unsigned long long)e->seq_id,
                        (unsigned long long)e->timestamp_ns,
                        bb_event_type_to_str(e->type));
                write_script_safe_json_str(fp, e->func_name);
                fprintf(fp, ",\"alloc_id\":%llu,\"addr\":\"0x%llx\",\"size\":%llu,\"file\":",
                        (unsigned long long)e->alloc_id,
                        (unsigned long long)e->ptr_addr,
                        (unsigned long long)e->size);
                write_script_safe_json_str(fp, e->file);
                fprintf(fp, ",\"line\":%d,\"category\":", e->line);
                write_script_safe_json_str(fp, e->category);
                fprintf(fp, ",\"msg\":");
                write_script_safe_json_str(fp, e->message);
                fprintf(fp, "}%s\n", (i + 1 < max_ev) ? "," : "");
            }
        }
        fprintf(fp, "  ],\n");

        fprintf(fp, "  \"logs\": {\n");
        fprintf(fp, "    \"stdout\": "); write_script_safe_json_str(fp, stdout_text ? stdout_text : ""); fprintf(fp, ",\n");
        fprintf(fp, "    \"stderr\": "); write_script_safe_json_str(fp, stderr_text ? stderr_text : ""); fprintf(fp, ",\n");
        fprintf(fp, "    \"build\": "); write_script_safe_json_str(fp, build_text ? build_text : ""); fprintf(fp, "\n");
        fprintf(fp, "  }\n");
    } else {
        fprintf(fp, "\n");
    }

    fprintf(fp, "}\n");
}

int bb_write_summary_json(const char *path,
                          const bb_case_metadata_t *meta,
                          const bb_event_store_t *events,
                          const bb_memory_report_t *mem,
                          const bb_trace_report_t *trace,
                          const bb_analysis_report_t *analysis) {
    if (!path || !meta) return -1;
    FILE *fp = fopen(path, "w");
    if (!fp) return -1;
    write_case_json_body(fp, meta, events, mem, trace, analysis, false, NULL, NULL, NULL);
    if (fclose(fp) != 0) return -1;
    return 0;
}

int bb_write_html_report(const char *path,
                         const bb_case_metadata_t *meta,
                         const bb_event_store_t *events,
                         const bb_memory_report_t *mem,
                         const bb_trace_report_t *trace,
                         const bb_analysis_report_t *analysis,
                         const char *stdout_text,
                         const char *stderr_text,
                         const char *build_text) {
    if (!path || !meta) return -1;
    FILE *fp = fopen(path, "w");
    if (!fp) return -1;

    fputs(
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"UTF-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n"
        "<title>BUGBUSTER Forensic Case Report</title>\n"
        "<style>\n"
        ":root {\n"
        "  --bg: #0b0f14;\n"
        "  --panel: #121821;\n"
        "  --panel2: #171f2b;\n"
        "  --border: #263142;\n"
        "  --text: #e2e8f0;\n"
        "  --muted: #8b9bb4;\n"
        "  --amber: #f59e0b;\n"
        "  --crimson: #ef4444;\n"
        "  --emerald: #10b981;\n"
        "  --cyan: #22d3ee;\n"
        "  --violet: #a78bfa;\n"
        "  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;\n"
        "  --sans: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;\n"
        "}\n"
        "* { box-sizing: border-box; }\n"
        "body { margin: 0; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.5; }\n"
        ".shell { max-width: 1360px; margin: 0 auto; padding: 24px; }\n"
        ".case-banner { background: linear-gradient(135deg, #121821 0%, #1a2230 100%); border: 1px solid var(--border); border-left: 4px solid var(--amber); border-radius: 10px; padding: 20px 24px; margin-bottom: 20px; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 16px; }\n"
        ".brand { font-family: var(--mono); font-size: 12px; letter-spacing: 0.14em; color: var(--amber); text-transform: uppercase; }\n"
        "h1 { margin: 4px 0 6px; font-size: 24px; font-weight: 700; }\n"
        "#case-title { overflow-wrap: anywhere; }\n"
        ".meta-pills { display: flex; flex-wrap: wrap; gap: 8px; align-items: flex-start; }\n"
        ".pill { background: var(--panel2); border: 1px solid var(--border); padding: 5px 10px; border-radius: 6px; font-family: var(--mono); font-size: 12px; }\n"
        ".badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-family: var(--mono); font-size: 11px; font-weight: 600; text-transform: uppercase; }\n"
        ".b-CONFIRMED, .b-CRITICAL { background: rgba(239,68,68,.18); color: #fca5a5; border: 1px solid rgba(239,68,68,.4); }\n"
        ".b-SUSPECTED, .b-HIGH { background: rgba(245,158,11,.18); color: #fcd34d; border: 1px solid rgba(245,158,11,.4); }\n"
        ".b-MEDIUM { background: rgba(34,211,238,.15); color: #67e8f9; border: 1px solid rgba(34,211,238,.35); }\n"
        ".b-INFORMATIONAL, .b-INFO, .b-FREED, .b-EXITED_OK { background: rgba(16,185,129,.16); color: #6ee7b7; border: 1px solid rgba(16,185,129,.35); }\n"
        ".b-LEAK_SUSPECT, .b-ACTIVE { background: rgba(245,158,11,.18); color: #fcd34d; border: 1px solid rgba(245,158,11,.4); }\n"
        ".nav-tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; border-bottom: 1px solid var(--border); padding-bottom: 12px; }\n"
        ".tab-btn { background: var(--panel); color: var(--muted); border: 1px solid var(--border); padding: 8px 14px; border-radius: 6px; cursor: pointer; font-size: 13px; font-weight: 600; }\n"
        ".tab-btn.active { background: var(--amber); color: #0b0f14; border-color: var(--amber); }\n"
        ".tab-btn:disabled { opacity: .55; cursor: default; }\n"
        ".panel { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 18px; margin-bottom: 18px; }\n"
        ".panel h2 { margin: 0 0 12px; font-size: 16px; letter-spacing: 0.02em; color: var(--amber); }\n"
        ".kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 18px; }\n"
        ".kpi { background: var(--panel2); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }\n"
        ".kpi-label { font-size: 11px; text-transform: uppercase; color: var(--muted); letter-spacing: 0.08em; }\n"
        ".kpi-val { font-family: var(--mono); font-size: 20px; font-weight: 700; margin-top: 4px; }\n",
        fp);
    fputs(
        ".filters { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }\n"
        ".range-note, #e-page { color: var(--muted); font-size: 13px; }\n"
        ".range-note:empty { display: none; }\n"
        "#e-page { align-self: center; }\n"
        ":focus-visible { outline: 2px solid var(--cyan); outline-offset: 3px; }\n"
        "@media (max-width: 520px) { .shell { padding: 12px; } .panel, .case-banner { padding: 14px; } }\n"
        "input, select { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; font-size: 13px; }\n"
        ".finding-card { background: var(--panel2); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 12px; }\n"
        ".finding-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }\n"
        ".finding-title { font-weight: 700; font-size: 15px; }\n"
        ".chain { margin: 12px 0; padding-left: 14px; border-left: 2px solid var(--amber); }\n"
        ".chain-step { margin-bottom: 6px; font-size: 13px; }\n"
        ".chain-tag { font-family: var(--mono); font-size: 11px; color: var(--cyan); margin-right: 6px; }\n"
        "pre { background: #070a0e; border: 1px solid var(--border); border-radius: 6px; padding: 12px; overflow-x: auto; font-family: var(--mono); font-size: 12px; color: #cbd5e1; white-space: pre-wrap; word-break: break-word; }\n"
        "table { width: 100%; border-collapse: collapse; font-size: 13px; }\n"
        "th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }\n"
        "th { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }\n"
        ".mono { font-family: var(--mono); font-size: 12px; }\n"
        ".bar-track { background: #0b0f14; border: 1px solid var(--border); height: 12px; border-radius: 6px; position: relative; min-width: 140px; overflow: hidden; }\n"
        ".bar-fill { position: absolute; top: 0; bottom: 0; border-radius: 4px; }\n"
        ".tree-node { font-family: var(--mono); font-size: 12px; padding: 4px 8px; border-left: 1px dashed #334155; margin-left: 14px; }\n"
        ".hidden { display: none; }\n"
        ".note-box { background: rgba(34,211,238,.08); border: 1px solid rgba(34,211,238,.25); border-radius: 8px; padding: 12px; font-size: 13px; margin-bottom: 12px; }\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        "<div class=\"shell\">\n"
        "  <div class=\"case-banner\">\n"
        "    <div style=\"min-width:0\">\n"
        "      <div class=\"brand\">BUGBUSTER</div>\n"
        "      <h1 id=\"case-title\">Case Investigation</h1>\n"
        "    </div>\n"
        "    <div class=\"meta-pills\" id=\"meta-pills\"></div>\n"
        "  </div>\n"
        "  <div class=\"kpi-grid\" id=\"kpi-grid\"></div>\n"
        "  <div class=\"nav-tabs\">\n"
        "    <button class=\"tab-btn active\" data-tab=\"findings\">Investigation Findings</button>\n"
        "    <button class=\"tab-btn\" data-tab=\"heap\">Heap &amp; Memory Lifecycle</button>\n"
        "    <button class=\"tab-btn\" data-tab=\"stack\">Stack &amp; Call Tree</button>\n"
        "    <button class=\"tab-btn\" data-tab=\"timeline\">Execution Timeline &amp; Events</button>\n"
        "    <button class=\"tab-btn\" data-tab=\"logs\">Logs &amp; Limitations</button>\n"
        "  </div>\n",
        fp);
    fputs(
        "  <div id=\"tab-findings\" class=\"tab-pane\">\n"
        "    <div class=\"panel\">\n"
        "      <h2>Investigation Findings &amp; Causal Reconstruction</h2>\n"
        "      <div class=\"filters\">\n"
        "        <input id=\"f-search\" type=\"search\" aria-label=\"Search findings\" placeholder=\"Search findings, files, functions\">\n"
        "        <select id=\"f-conf\" aria-label=\"Confidence\"><option value=\"\">All Confidences</option><option>CONFIRMED</option><option>SUSPECTED</option><option>INFORMATIONAL</option></select>\n"
        "        <select id=\"f-sev\" aria-label=\"Severity\"><option value=\"\">All Severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option></select>\n"
        "        <select id=\"f-cat\" aria-label=\"Category\"><option value=\"\">All Categories</option></select>\n"
        "      </div>\n"
        "      <div id=\"findings-list\"></div>\n"
        "    </div>\n"
        "  </div>\n"
        "  <div id=\"tab-heap\" class=\"tab-pane hidden\">\n"
        "    <div class=\"panel\">\n"
        "      <h2>Heap Forensics (Tracked BB_* Allocations)</h2>\n"
        "      <div class=\"note-box\">Distinction: Metrics below reflect allocations recorded through explicit <code>BB_MALLOC</code> / <code>BB_CALLOC</code> / <code>BB_REALLOC</code> / <code>BB_FREE</code> instrumentation. External raw heap operations are covered by compiler sanitizers when enabled.</div>\n"
        "      <div id=\"heap-kpis\" class=\"kpi-grid\"></div>\n"
        "      <p id=\"alloc-range\" class=\"range-note\"></p>\n"
        "      <div style=\"overflow-x:auto\"><table><thead><tr><th>ID</th><th>Address</th><th>Size</th><th>Status</th><th>Allocated At</th><th>Freed At</th><th>Lifecycle Span</th></tr></thead><tbody id=\"alloc-tbody\"></tbody></table></div>\n"
        "    </div>\n"
        "  </div>\n"
        "  <div id=\"tab-stack\" class=\"tab-pane hidden\">\n"
        "    <div class=\"panel\">\n"
        "      <h2>Stack &amp; Function Call Analysis</h2>\n"
        "      <div class=\"note-box\">Distinction: The call tree below is a <strong>logical call trace</strong> reconstructed from <code>-finstrument-functions</code> entry/exit hooks (it does not measure physical stack frame bytes). Stack buffer overflows are diagnosed separately by AddressSanitizer.</div>\n"
        "      <h3>Function Summary</h3>\n"
        "      <div style=\"overflow-x:auto; margin-bottom:18px\"><table><thead><tr><th>Function</th><th>Calls</th><th>Total (ms)</th><th>Min (us)</th><th>Max (us)</th><th>Tracked Allocs</th></tr></thead><tbody id=\"func-tbody\"></tbody></table></div>\n"
        "      <h3>Logical Call Tree</h3>\n"
        "      <p id=\"trace-range\" class=\"range-note\"></p>\n"
        "      <div id=\"call-tree\"></div>\n"
        "    </div>\n"
        "  </div>\n"
        "  <div id=\"tab-timeline\" class=\"tab-pane hidden\">\n"
        "    <div class=\"panel\">\n"
        "      <h2>Execution Timeline &amp; Event Inspector</h2>\n"
        "      <div class=\"filters\">\n"
        "        <input id=\"e-search\" type=\"search\" aria-label=\"Search events\" placeholder=\"Search events\">\n"
        "        <select id=\"e-type\" aria-label=\"Event type\"><option value=\"\">All Event Types</option></select>\n"
        "      </div>\n"
        "      <p id=\"event-range\" class=\"range-note\"></p>\n"
        "      <p id=\"event-errors\" class=\"range-note\"></p>\n"
        "      <div class=\"filters\"><button class=\"tab-btn\" id=\"e-prev\">Previous</button><button class=\"tab-btn\" id=\"e-next\">Next</button><span id=\"e-page\" role=\"status\"></span></div>\n"
        "      <div style=\"overflow-x:auto\"><table><thead><tr><th>Seq</th><th>Time (ms)</th><th>Type</th><th>Function / File</th><th>Memory</th><th>Details</th></tr></thead><tbody id=\"events-tbody\"></tbody></table></div>\n"
        "    </div>\n"
        "  </div>\n"
        "  <div id=\"tab-logs\" class=\"tab-pane hidden\">\n"
        "    <div class=\"panel\">\n"
        "      <h2>Detection Scope &amp; Limitations</h2>\n"
        "      <ul id=\"limitations-list\"></ul>\n"
        "      <h3>Compiler Command &amp; Build Log</h3>\n"
        "      <pre id=\"log-build\"></pre>\n"
        "      <h3>Target Stdout</h3>\n"
        "      <pre id=\"log-stdout\"></pre>\n"
        "      <h3>Target Stderr / Sanitizer Diagnostics</h3>\n"
        "      <pre id=\"log-stderr\"></pre>\n"
        "    </div>\n"
        "  </div>\n"
        "</div>\n"
        "<script id=\"bb-case-data\" type=\"application/json\">\n",
        fp);

    write_case_json_body(fp, meta, events, mem, trace, analysis, true, stdout_text, stderr_text, build_text);

    fputs(
        "</script>\n"
        "<script>\n"
        "(function(){\n"
        "  const D = JSON.parse(document.getElementById('bb-case-data').textContent);\n"
        "  const showPreview = (id, displayed, total, log) => {\n"
        "    if (displayed < total) document.getElementById(id).textContent =\n"
        "      'Showing the first ' + displayed + ' of ' + total + ' records. Full log: ' + log;\n"
        "  };\n"
        "  showPreview('alloc-range', D.allocations.length, D.memory_stats.total_alloc_count, 'events.jsonl');\n"
        "  showPreview('trace-range', D.call_nodes.length, D.trace_stats.call_node_count, 'events.jsonl');\n"
        "  showPreview('event-range', D.events.length, D.events_summary.total_events, 'events.jsonl');\n"
        "  if (D.events_summary.parse_errors) document.getElementById('event-errors').textContent =\n"
        "    D.events_summary.parse_errors + ' event records could not be read. See events.jsonl.';\n"
        "  const esc = (s) => String(s ?? '').replace(/[&<>\"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));\n"
        "  document.getElementById('case-title').textContent = `${D.case_id} — ${D.source_path}`;\n"
        "  document.getElementById('meta-pills').innerHTML = [\n"
        "    `<span class='pill'>Mode: ${esc(D.mode)}</span>`,\n"
        "    `<span class='pill'>Status: <span class='badge b-${esc(D.status)}'>${esc(D.status)}</span></span>`,\n"
        "    `<span class='pill'>Duration: ${D.execution.duration_ms.toFixed(2)} ms</span>`,\n"
        "    `<span class='pill'>Compiler: ${esc(D.compiler.path)}</span>`\n"
        "  ].join('');\n"
        "  document.getElementById('kpi-grid').innerHTML = [\n"
        "    {l:'Confirmed Findings', v:D.findings_summary.confirmed, c: D.findings_summary.confirmed ? 'var(--crimson)' : 'var(--emerald)'},\n"
        "    {l:'Suspected Issues', v:D.findings_summary.suspected, c: D.findings_summary.suspected ? 'var(--amber)' : 'var(--text)'},\n"
        "    {l:'Tracked Peak Heap', v:`${D.memory_stats.peak_allocated_bytes} B`, c:'var(--cyan)'},\n"
        "    {l:'Leak Candidates', v:`${D.memory_stats.leak_candidate_count} (${D.memory_stats.leak_candidate_bytes} B)`, c: D.memory_stats.leak_candidate_count ? 'var(--amber)' : 'var(--emerald)'},\n"
        "    {l:'Events Recorded', v:D.events_summary.total_events, c:'var(--text)'},\n"
        "    {l:'Call Nodes / Depth', v:`${D.trace_stats.call_node_count} / d=${D.trace_stats.max_depth}`, c:'var(--violet)'}\n"
        "  ].map(k => `<div class='kpi'><div class='kpi-label'>${k.l}</div><div class='kpi-val' style='color:${k.c}'>${esc(k.v)}</div></div>`).join('');\n"
        "\n"
        "  const tabs = document.querySelectorAll('.nav-tabs .tab-btn');\n"
        "  tabs.forEach(btn => {\n"
        "    btn.setAttribute('aria-pressed', btn.classList.contains('active'));\n"
        "    btn.setAttribute('aria-controls', 'tab-' + btn.dataset.tab);\n"
        "    btn.addEventListener('click', () => {\n"
        "      tabs.forEach(b => { b.classList.toggle('active', b === btn); b.setAttribute('aria-pressed', b === btn); });\n"
        "      document.querySelectorAll('.tab-pane').forEach(p => p.classList.add('hidden'));\n"
        "      document.getElementById('tab-' + btn.dataset.tab).classList.remove('hidden');\n"
        "    });\n"
        "  });\n"
        "\n"
        "  const cats = [...new Set(D.findings.map(f => f.category))];\n"
        "  const fCat = document.getElementById('f-cat');\n"
        "  cats.forEach(c => { const o = document.createElement('option'); o.value = c; o.textContent = c; fCat.appendChild(o); });\n",
        fp);
    fputs(
        "  function renderFindings(){\n"
        "    const q = document.getElementById('f-search').value.toLowerCase();\n"
        "    const cf = document.getElementById('f-conf').value;\n"
        "    const sv = document.getElementById('f-sev').value;\n"
        "    const ct = fCat.value;\n"
        "    const rows = D.findings.filter(f => {\n"
        "      if (cf && f.confidence !== cf) return false;\n"
        "      if (sv && f.severity !== sv) return false;\n"
        "      if (ct && f.category !== ct) return false;\n"
        "      if (q && !(f.title + ' ' + f.file + ' ' + f.function + ' ' + f.evidence).toLowerCase().includes(q)) return false;\n"
        "      return true;\n"
        "    });\n"
        "    document.getElementById('findings-list').innerHTML = rows.length ? rows.map(f => `\n"
        "      <div class='finding-card'>\n"
        "        <div class='finding-head'>\n"
        "          <div class='finding-title'>[F${String(f.id).padStart(3,'0')}] ${esc(f.title)}</div>\n"
        "          <div><span class='badge b-${esc(f.confidence)}'>${esc(f.confidence)}</span> <span class='badge b-${esc(f.severity)}'>${esc(f.severity)}</span> <span class='pill'>${esc(f.category)}</span></div>\n"
        "        </div>\n"
        "        <div class='mono' style='color:var(--muted);margin-top:6px'>${f.file ? `Location: ${esc(f.file)}:${f.line}` : 'Location: runtime/process'}${f.function ? ` in ${esc(f.function)}()` : ''}${f.related_alloc_id ? ` | Alloc #${f.related_alloc_id}` : ''}</div>\n"
        "        <p style='margin:8px 0 4px'><strong>Confidence Basis:</strong> ${esc(f.confidence_reason)}</p>\n"
        "        ${f.causal_chain.length ? `<div class='chain'>${f.causal_chain.map(s => `<div class='chain-step'><span class='chain-tag'>[${esc(s.tag)}]</span>${esc(s.summary)}</div>`).join('')}</div>` : ''}\n"
        "        <p style='margin:6px 0'><strong>Explanation:</strong> ${esc(f.explanation)}</p>\n"
        "        <p style='margin:6px 0;color:var(--emerald)'><strong>Suggested Fix:</strong> ${esc(f.remediation)}</p>\n"
        "        <details><summary style='cursor:pointer;color:var(--cyan)'>Inspect Diagnostic Evidence</summary><pre>${esc(f.evidence)}</pre></details>\n"
        "      </div>`).join('') : '<p style=\"color:var(--muted)\">No matching findings.</p>';\n"
        "  }\n"
        "  ['f-search','f-conf','f-sev','f-cat'].forEach(id => document.getElementById(id).addEventListener('input', renderFindings));\n"
        "  renderFindings();\n",
        fp);
    fputs(
        "\n"
        "  const ms = D.memory_stats;\n"
        "  document.getElementById('heap-kpis').innerHTML = [\n"
        "    ['Total Allocated', `${ms.total_allocated_bytes} B (${ms.total_alloc_count} allocs)`],\n"
        "    ['Total Freed', `${ms.total_freed_bytes} B (${ms.completed_alloc_count} freed)`],\n"
        "    ['Active at End', `${ms.current_allocated_bytes} B (${ms.active_alloc_count} active)`],\n"
        "    ['Peak Heap', `${ms.peak_allocated_bytes} B`],\n"
        "    ['Reallocs / Warnings', `${ms.realloc_count} / ${ms.warning_count}`],\n"
        "    ['Avg / Max Lifetime', `${(ms.avg_lifetime_ns/1e3).toFixed(1)} us / ${(ms.max_lifetime_ns/1e3).toFixed(1)} us`]\n"
        "  ].map(x => `<div class='kpi'><div class='kpi-label'>${x[0]}</div><div class='kpi-val' style='font-size:15px'>${esc(x[1])}</div></div>`).join('');\n"
        "  const maxTs = Math.max(1, ...D.allocations.map(a => Math.max(a.alloc_ts_ns, a.free_ts_ns)), ...D.events.map(e => e.ts_ns));\n"
        "  document.getElementById('alloc-tbody').innerHTML = D.allocations.length ? D.allocations.map(a => {\n"
        "    const left = (a.alloc_ts_ns / maxTs * 100).toFixed(1);\n"
        "    const end = a.status === 'FREED' ? a.free_ts_ns : maxTs;\n"
        "    const width = Math.max(3, ((end - a.alloc_ts_ns) / maxTs * 100)).toFixed(1);\n"
        "    const col = a.status === 'FREED' ? 'var(--emerald)' : 'var(--amber)';\n"
        "    return `<tr><td class='mono'>#${a.id}</td><td class='mono'>${esc(a.addr)}</td><td class='mono'>${a.size} B</td>` +\n"
        "      `<td><span class='badge b-${esc(a.status)}'>${esc(a.status)}</span></td>` +\n"
        "      `<td class='mono'>${esc(a.func)}() @ ${esc(a.file)}:${a.line}</td>` +\n"
        "      `<td class='mono'>${a.freed_line ? `${esc(a.freed_func)}() @ ${esc(a.freed_file)}:${a.freed_line}` : '—'}</td>` +\n"
        "      `<td><div class='bar-track'><div class='bar-fill' style='left:${left}%;width:${width}%;background:${col}'></div></div></td></tr>`;\n"
        "  }).join('') : '<tr><td colspan=\"7\" style=\"color:var(--muted)\">No tracked BB_* allocations recorded in this mode.</td></tr>';\n"
        "\n"
        "  document.getElementById('func-tbody').innerHTML = D.func_stats.length ? D.func_stats.map(s =>\n"
        "    `<tr><td class='mono'>${esc(s.func)}()</td><td class='mono'>${s.calls}</td><td class='mono'>${(s.total_ns/1e6).toFixed(3)}</td><td class='mono'>${(s.min_ns/1e3).toFixed(1)}</td><td class='mono'>${(s.max_ns/1e3).toFixed(1)}</td><td class='mono'>${s.allocs}</td></tr>`\n"
        "  ).join('') : '<tr><td colspan=\"6\" style=\"color:var(--muted)\">No -finstrument-functions trace recorded in this mode.</td></tr>';\n"
        "  document.getElementById('call-tree').innerHTML = D.call_nodes.length ? D.call_nodes.map(n =>\n"
        "    `<div class='tree-node' style='margin-left:${n.depth*18}px'>${'↳ '}${esc(n.func)}() <span style='color:var(--muted)'>[seq ${n.enter_seq}${n.closed ? `..${n.exit_seq}, ${(n.duration_ns/1e3).toFixed(1)} us` : ', unclosed'}${n.alloc_count ? `, ${n.alloc_count} allocs` : ''}]</span></div>`\n"
        "  ).join('') : '<p style=\"color:var(--muted)\">No logical call tree available.</p>';\n",
        fp);
    fputs(
        "\n"
        "  const etypes = [...new Set(D.events.map(e => e.type))];\n"
        "  const eType = document.getElementById('e-type');\n"
        "  etypes.forEach(t => { const o = document.createElement('option'); o.value = t; o.textContent = t; eType.appendChild(o); });\n"
        "  const prev = document.getElementById('e-prev');\n"
        "  const next = document.getElementById('e-next');\n"
        "  const pageSize = 100;\n"
        "  let page = 0;\n"
        "  function renderEvents(){\n"
        "    const q = document.getElementById('e-search').value.toLowerCase();\n"
        "    const tp = eType.value;\n"
        "    const rows = D.events.filter(e => (!tp || e.type === tp) && (!q || (e.func + ' ' + e.file + ' ' + e.msg + ' ' + e.category).toLowerCase().includes(q)));\n"
        "    const start = page * pageSize;\n"
        "    const end = Math.min(start + pageSize, rows.length);\n"
        "    prev.disabled = page === 0;\n"
        "    next.disabled = end >= rows.length;\n"
        "    document.getElementById('e-page').textContent = rows.length ? (start + 1) + '–' + end + ' of ' + rows.length : '0 events';\n"
        "    document.getElementById('events-tbody').innerHTML = rows.length ? rows.slice(start, end).map(e =>\n"
        "      `<tr><td class='mono'>${e.seq}</td><td class='mono'>${(e.ts_ns/1e6).toFixed(3)}</td><td class='mono'>${esc(e.type)}</td>` +\n"
        "      `<td class='mono'>${e.func ? esc(e.func)+'()' : ''}${e.file ? ' @ '+esc(e.file)+':'+e.line : ''}</td>` +\n"
        "      `<td class='mono'>${e.alloc_id ? '#'+e.alloc_id+' ' : ''}${e.addr !== '0x0' ? esc(e.addr)+' ' : ''}${e.size ? e.size+'B' : ''}</td>` +\n"
        "      `<td>${esc(e.category)} ${esc(e.msg)}</td></tr>`\n"
        "    ).join('') : '<tr><td colspan=\"6\" style=\"color:var(--muted)\">No events match filter.</td></tr>';\n"
        "  }\n"
        "  ['e-search','e-type'].forEach(id => document.getElementById(id).addEventListener('input', () => { page = 0; renderEvents(); }));\n"
        "  prev.addEventListener('click', () => { page--; renderEvents(); });\n"
        "  next.addEventListener('click', () => { page++; renderEvents(); });\n"
        "  renderEvents();\n"
        "\n"
        "  document.getElementById('limitations-list').innerHTML = D.detection_limitations.map(l => `<li>${esc(l)}</li>`).join('');\n"
        "  document.getElementById('log-build').textContent = (D.compiler.command ? '$ ' + D.compiler.command + '\\n\\n' : '') + (D.logs.build || '(empty)');\n"
        "  document.getElementById('log-stdout').textContent = D.logs.stdout || '(empty)';\n"
        "  document.getElementById('log-stderr').textContent = D.logs.stderr || '(empty)';\n"
        "})();\n"
        "</script>\n"
        "</body>\n"
        "</html>\n",
        fp);

    if (fclose(fp) != 0) return -1;
    return 0;
}
