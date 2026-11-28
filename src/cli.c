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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(void) {
    printf(
        "BUGBUSTER %s — C Program Crime Investigation System\n"
        "\"Every bug has a motive. Every memory leak has a suspect.\"\n\n"
        "Usage:\n"
        "  bugbuster doctor\n"
        "  bugbuster run <source.c> [options] [-- target-args...]\n"
        "  bugbuster report <run-directory>\n"
        "  bugbuster demos list\n"
        "  bugbuster demos run <demo-name> [options]\n\n"
        "Options:\n"
        "  --mode <tracked|sanitize|full>   Investigation mode (default: full)\n"
        "  --output <dir>                   Base runs directory (default: .bugbuster/runs)\n"
        "  --timeout <seconds>              Target execution timeout (default: 10)\n"
        "  --fail-on-findings               Exit 3 for confirmed or suspected findings or a failed target\n"
        "  --verbose                        Show compiler commands and extra telemetry\n"
        "  --help                           Show this help message\n"
        "  --version                        Show BUGBUSTER version\n",
        BB_VERSION);
}

static bool copy_cli_value(char *dst, size_t cap, const char *value, const char *label,
                           char *err, size_t err_cap) {
    if (*value == '\0' || strlen(value) >= cap || strpbrk(value, "\r\n")) {
        snprintf(err, err_cap, "Invalid %s: expected a nonempty value under %zu bytes on one line.", label, cap);
        return false;
    }
    bb_strlcpy(dst, value, cap);
    return true;
}

int bb_cli_parse(int argc, char **argv, bb_cli_opts_t *opts, char *err_buf, size_t err_cap) {
    if (!opts) return -1;
    memset(opts, 0, sizeof(*opts));
    opts->mode = BB_MODE_FULL;
    opts->timeout_sec = 10;
    bb_strlcpy(opts->output_base, ".bugbuster/runs", sizeof(opts->output_base));

    if (argc < 2) {
        opts->command = BB_CMD_HELP;
        return 0;
    }

    const char *cmd = argv[1];
    int arg_start = 2;

    int help_pos = argc >= 3 && strcmp(cmd, "demos") == 0 && strcmp(argv[2], "run") == 0 ? 3 : 2;
    if (argc > help_pos &&
        (strcmp(argv[help_pos], "-h") == 0 || strcmp(argv[help_pos], "--help") == 0) &&
        (strcmp(cmd, "doctor") == 0 || strcmp(cmd, "run") == 0 ||
         strcmp(cmd, "report") == 0 || strcmp(cmd, "demos") == 0)) {
        opts->command = BB_CMD_HELP;
        return 0;
    }

    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0 || strcmp(cmd, "help") == 0) {
        opts->command = BB_CMD_HELP;
        return 0;
    }
    if (strcmp(cmd, "--version") == 0 || strcmp(cmd, "-V") == 0 || strcmp(cmd, "version") == 0) {
        opts->command = BB_CMD_VERSION;
        return 0;
    }
    if (strcmp(cmd, "doctor") == 0) {
        opts->command = BB_CMD_DOCTOR;
    } else if (strcmp(cmd, "run") == 0) {
        opts->command = BB_CMD_RUN;
        if (argc < 3 || argv[2][0] == '-') {
            snprintf(err_buf, err_cap, "Missing <source.c> argument for 'run'.");
            return -1;
        }
        if (!copy_cli_value(opts->source_path, sizeof(opts->source_path), argv[2], "source path",
                            err_buf, err_cap)) return -1;
        arg_start = 3;
    } else if (strcmp(cmd, "report") == 0) {
        opts->command = BB_CMD_REPORT;
        if (argc < 3 || argv[2][0] == '-') {
            snprintf(err_buf, err_cap, "Missing <run-directory> argument for 'report'.");
            return -1;
        }
        if (!copy_cli_value(opts->run_dir, sizeof(opts->run_dir) - sizeof("/case_meta.txt") + 1,
                            argv[2], "run directory", err_buf, err_cap)) return -1;
        arg_start = 3;
    } else if (strcmp(cmd, "demos") == 0) {
        if (argc < 3) {
            snprintf(err_buf, err_cap, "Expected 'demos list' or 'demos run <name>'.");
            return -1;
        }
        if (strcmp(argv[2], "list") == 0) {
            opts->command = BB_CMD_DEMOS_LIST;
            arg_start = 3;
        } else if (strcmp(argv[2], "run") == 0) {
            opts->command = BB_CMD_DEMOS_RUN;
            if (argc < 4 || argv[3][0] == '-') {
                snprintf(err_buf, err_cap, "Missing <demo-name> for 'demos run'.");
                return -1;
            }
            if (!copy_cli_value(opts->demo_name, sizeof(opts->demo_name), argv[3], "demo name",
                                err_buf, err_cap)) return -1;
            arg_start = 4;
        } else {
            snprintf(err_buf, err_cap, "Unknown demos subcommand '%s'.", argv[2]);
            return -1;
        }
    } else {
        snprintf(err_buf, err_cap, "Unknown command '%s'. Use --help for usage.", cmd);
        return -1;
    }

    bool can_run = opts->command == BB_CMD_RUN || opts->command == BB_CMD_DEMOS_RUN;
    for (int i = arg_start; i < argc; i++) {
        if (!can_run && strcmp(argv[i], "--help") != 0 && strcmp(argv[i], "-h") != 0 &&
            strcmp(argv[i], "--version") != 0 && strcmp(argv[i], "-V") != 0 &&
            !(opts->command == BB_CMD_DOCTOR &&
              (strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0))) {
            snprintf(err_buf, err_cap, "Option '%s' is not valid for this command.", argv[i]);
            return -1;
        }
        if (strcmp(argv[i], "--") == 0) {
            opts->target_argc = argc - (i + 1);
            opts->target_argv = &argv[i + 1];
            break;
        }
        if (strcmp(argv[i], "--mode") == 0) {
            if (i + 1 >= argc) {
                snprintf(err_buf, err_cap, "--mode requires an argument (tracked|sanitize|full).");
                return -1;
            }
            if (!bb_str_to_mode(argv[++i], &opts->mode)) {
                snprintf(err_buf, err_cap, "Invalid mode '%s'. Expected tracked, sanitize, or full.", argv[i]);
                return -1;
            }
        } else if (strcmp(argv[i], "--output") == 0) {
            if (i + 1 >= argc) {
                snprintf(err_buf, err_cap, "--output requires a directory path.");
                return -1;
            }
            if (!copy_cli_value(opts->output_base, sizeof(opts->output_base) - sizeof("/run_99999/case_meta.txt") + 1,
                                argv[++i], "output directory", err_buf, err_cap)) return -1;
        } else if (strcmp(argv[i], "--timeout") == 0) {
            if (i + 1 >= argc) {
                snprintf(err_buf, err_cap, "--timeout requires a positive integer (seconds).");
                return -1;
            }
            char *endp = NULL;
            long v = strtol(argv[++i], &endp, 10);
            if (!endp || *endp != '\0' || v <= 0 || v > 3600) {
                snprintf(err_buf, err_cap, "Invalid timeout '%s' (must be 1..3600 seconds).", argv[i]);
                return -1;
            }
            opts->timeout_sec = (int)v;
        } else if (strcmp(argv[i], "--fail-on-findings") == 0) {
            opts->fail_on_findings = true;
        } else if (strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0) {
            opts->verbose = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            opts->command = BB_CMD_HELP;
            return 0;
        } else if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
            opts->command = BB_CMD_VERSION;
            return 0;
        } else {
            snprintf(err_buf, err_cap, "Unexpected argument '%s'.", argv[i]);
            return -1;
        }
    }
    return 0;
}

static void print_investigation_summary(const bb_case_metadata_t *meta,
                                        const bb_event_store_t *events,
                                        const bb_memory_report_t *mem,
                                        const bb_trace_report_t *trace,
                                        const bb_analysis_report_t *analysis) {
    printf("\n=== BUGBUSTER Investigation Report: %s ===\n", meta->case_id);
    printf("Target         : %s\n", meta->source_path);
    printf("Mode           : %s\n", bb_mode_to_str(meta->mode));
    printf("Compile        : %s (exit=%d)\n", meta->compile.success ? "OK" : "FAILED", meta->compile.exit_code);
    if (meta->compile.success) {
        if (meta->exec.harness_error) {
            printf("Execution      : ERROR (%s)\n", strerror(meta->exec.harness_error));
        } else if (meta->exec.timed_out) {
            printf("Execution      : TIMED OUT after %.2f ms\n", (double)meta->exec.duration_ns / 1e6);
        } else if (meta->exec.signaled) {
            printf("Execution      : TERMINATED BY SIGNAL %d (%.2f ms)\n",
                   meta->exec.term_signal, (double)meta->exec.duration_ns / 1e6);
        } else {
            printf("Execution      : exited=%d (%.2f ms)\n",
                   meta->exec.exit_code, (double)meta->exec.duration_ns / 1e6);
        }
    }
    printf("Events Logged  : %zu\n", events->count);
    if (events->parse_errors) printf("Unreadable Events: %zu\n", events->parse_errors);
    printf("Tracked Heap   : total=%llu B, freed=%llu B, peak=%llu B, active=%llu allocs (%llu leaks)\n",
           (unsigned long long)mem->stats.total_allocated_bytes,
           (unsigned long long)mem->stats.total_freed_bytes,
           (unsigned long long)mem->stats.peak_allocated_bytes,
           (unsigned long long)mem->stats.active_alloc_count,
           (unsigned long long)mem->stats.leak_candidate_count);
    printf("Call Trace     : %zu call nodes across %zu functions (max depth %u)\n",
           trace->node_count, trace->stat_count, trace->max_depth);

    printf("\nFindings (%zu total: %zu confirmed, %zu suspected, %zu info):\n",
           analysis->finding_count, analysis->confirmed_count,
           analysis->suspected_count, analysis->info_count);

    for (size_t i = 0; i < analysis->finding_count; i++) {
        const bb_finding_t *f = &analysis->findings[i];
        printf("  [F%03llu] [%s/%s] %s: %s\n",
               (unsigned long long)f->finding_id,
               bb_confidence_to_str(f->confidence),
               bb_severity_to_str(f->severity),
               bb_category_to_str(f->category),
               f->title);
        if (f->source_file[0] != '\0') {
            printf("          Location: %s:%d%s%s\n",
                   f->source_file, f->source_line,
                   f->function_name[0] ? " in " : "",
                   f->function_name[0] ? f->function_name : "");
        }
        if (f->chain_count > 0) {
            printf("          Chronology:\n");
            for (size_t s = 0; s < f->chain_count; s++) {
                printf("            %u. [%s] %s\n",
                       f->chain[s].step_num, f->chain[s].tag, f->chain[s].summary);
            }
        }
        if (f->remediation[0] != '\0') {
            printf("          Fix: %s\n", f->remediation);
        }
    }

    printf("\nArtifacts saved in: %s\n", meta->run_dir);
    printf("  - %s/report.html\n", meta->run_dir);
    printf("  - %s/summary.json\n", meta->run_dir);
    char events_path[BB_MAX_PATH];
    snprintf(events_path, sizeof(events_path), "%s/events.jsonl", meta->run_dir);
    if (bb_file_exists(events_path)) printf("  - %s\n", events_path);
}

static int analyze_and_render_run(const bb_case_metadata_t *meta, bool fail_on_findings) {
    char events_path[BB_MAX_PATH];
    char stdout_path[BB_MAX_PATH];
    char stderr_path[BB_MAX_PATH];
    char build_path[BB_MAX_PATH];
    char summary_path[BB_MAX_PATH];
    char html_path[BB_MAX_PATH];

    snprintf(events_path, sizeof(events_path), "%s/events.jsonl", meta->run_dir);
    snprintf(stdout_path, sizeof(stdout_path), "%s/stdout.log", meta->run_dir);
    snprintf(stderr_path, sizeof(stderr_path), "%s/stderr.log", meta->run_dir);
    snprintf(build_path, sizeof(build_path), "%s/build.log", meta->run_dir);
    snprintf(summary_path, sizeof(summary_path), "%s/summary.json", meta->run_dir);
    snprintf(html_path, sizeof(html_path), "%s/report.html", meta->run_dir);

    bb_event_store_t events;
    bb_event_store_init(&events);
    if (bb_file_exists(events_path)) {
        bb_event_store_load_jsonl(&events, events_path);
    }

    char *stdout_text = bb_read_entire_file(stdout_path, NULL);
    char *stderr_text = bb_read_entire_file(stderr_path, NULL);
    char *build_text = bb_read_entire_file(build_path, NULL);

    bb_trace_report_t trace;
    bb_trace_report_init(&trace);
    bb_tracer_analyze_events(&trace, &events);

    bb_memory_report_t mem;
    bb_memory_report_init(&mem);
    bb_memory_analyze_events(&mem, &events, &trace, meta->exec.exited_normally && !meta->exec.timed_out);

    bb_analysis_report_t raw_san;
    bb_analysis_init(&raw_san);
    if (stderr_text) {
        bb_analyzer_parse_sanitizers(stderr_text, &raw_san);
    }

    bb_analysis_report_t analysis;
    bb_analysis_init(&analysis);
    bb_causal_investigate(&analysis, &raw_san, &events, &mem, &trace, &meta->exec, &meta->compile, meta->mode);

    int rc = 0;
    if (bb_write_summary_json(summary_path, meta, &events, &mem, &trace, &analysis) != 0) {
        fprintf(stderr, "bugbuster: failed to write %s\n", summary_path);
        rc = 1;
    }
    if (bb_write_html_report(html_path, meta, &events, &mem, &trace, &analysis,
                             stdout_text ? stdout_text : "",
                             stderr_text ? stderr_text : "",
                             build_text ? build_text : "") != 0) {
        fprintf(stderr, "bugbuster: failed to write %s\n", html_path);
        rc = 1;
    }

    if (rc == 0) print_investigation_summary(meta, &events, &mem, &trace, &analysis);
    if (rc == 0 && fail_on_findings &&
        (analysis.confirmed_count || analysis.suspected_count || meta->exec.timed_out ||
         meta->exec.signaled || meta->exec.exit_code != 0)) rc = 3;

    free(stdout_text);
    free(stderr_text);
    free(build_text);
    bb_analysis_free(&analysis);
    bb_analysis_free(&raw_san);
    bb_memory_report_free(&mem);
    bb_trace_report_free(&trace);
    bb_event_store_free(&events);
    return rc;
}

static int run_investigation(const bb_cli_opts_t *opts, const char *source_path) {
    if (!bb_file_exists(source_path)) {
        fprintf(stderr, "bugbuster: source file not found: %s\n", source_path);
        return 1;
    }

    bb_case_metadata_t meta;
    memset(&meta, 0, sizeof(meta));
    bb_strlcpy(meta.source_path, source_path, sizeof(meta.source_path));
    meta.mode = opts->mode;
    bb_format_iso_utc(meta.started_iso, sizeof(meta.started_iso));

    if (bb_probe_toolchain(&meta.toolchain, opts->verbose) != 0 || !meta.toolchain.available) {
        fprintf(stderr, "bugbuster: no usable C compiler found.\n");
        return 1;
    }

    if (bb_allocate_run_dir(opts->output_base, meta.run_dir, sizeof(meta.run_dir),
                            meta.case_id, sizeof(meta.case_id)) != 0) {
        fprintf(stderr, "bugbuster: failed to create run directory under %s\n", opts->output_base);
        return 1;
    }

    if (opts->mode == BB_MODE_SANITIZE &&
        !meta.toolchain.has_asan && !meta.toolchain.has_ubsan && !meta.toolchain.has_lsan) {
        fprintf(stderr, "bugbuster: no supported sanitizer found; run 'bugbuster doctor'.\n");
        return 1;
    }
    if (bb_compile_target(&meta.toolchain, source_path, meta.run_dir, opts->mode, opts->verbose, &meta.compile) != 0 &&
        meta.compile.exit_code == 0) {
        meta.compile.exit_code = 1;
    }

    if (meta.compile.success) {
        bb_execute_target(meta.compile.binary_path, meta.run_dir, opts->mode,
                          opts->timeout_sec, opts->target_argc, opts->target_argv, &meta.exec);
    }

    char meta_path[BB_MAX_PATH];
    snprintf(meta_path, sizeof(meta_path), "%s/case_meta.txt", meta.run_dir);
    int metadata_result = bb_save_case_metadata(&meta, meta_path);
    if (metadata_result != 0) fprintf(stderr, "bugbuster: failed to write %s\n", meta_path);

    int rc = analyze_and_render_run(&meta, opts->fail_on_findings);
    if (!meta.compile.success || meta.exec.harness_error || metadata_result != 0) {
        return 1;
    }
    return rc;
}

int bb_cli_main(int argc, char **argv) {
    bb_cli_opts_t opts;
    char err_buf[512] = {0};
    if (bb_cli_parse(argc, argv, &opts, err_buf, sizeof(err_buf)) != 0) {
        fprintf(stderr, "bugbuster: %s\n", err_buf);
        return 2;
    }

    switch (opts.command) {
        case BB_CMD_HELP:
            print_usage();
            return 0;

        case BB_CMD_VERSION:
            printf("bugbuster %s\n", BB_VERSION);
            return 0;

        case BB_CMD_DOCTOR: {
            bb_toolchain_t tc;
            bb_probe_toolchain(&tc, opts.verbose);
            bb_print_doctor(&tc);
            return tc.available ? 0 : 1;
        }

        case BB_CMD_RUN:
            return run_investigation(&opts, opts.source_path);

        case BB_CMD_REPORT: {
            if (!bb_dir_exists(opts.run_dir)) {
                fprintf(stderr, "bugbuster: run directory does not exist: %s\n", opts.run_dir);
                return 1;
            }
            bb_case_metadata_t meta;
            memset(&meta, 0, sizeof(meta));
            char meta_path[BB_MAX_PATH];
            snprintf(meta_path, sizeof(meta_path), "%s/case_meta.txt", opts.run_dir);
            if (bb_load_case_metadata(&meta, meta_path) != 0) {
                fprintf(stderr, "bugbuster: missing or invalid run metadata: %s\n", meta_path);
                return 1;
            }
            bb_strlcpy(meta.run_dir, opts.run_dir, sizeof(meta.run_dir));
            return analyze_and_render_run(&meta, false);
        }

        case BB_CMD_DEMOS_LIST: {
            printf("=== BUGBUSTER Demonstration Laboratory ===\n");
            size_t count = bb_demos_count();
            for (size_t i = 0; i < count; i++) {
                const bb_demo_info_t *d = bb_demos_get(i);
                printf("  %-16s (%s)\n", d->name, d->source_relpath);
                printf("      Description : %s\n", d->description);
                printf("      Mechanism   : %s\n", d->expected_mechanism);
                printf("      Expected    : %s\n", d->expected_result);
            }
            return 0;
        }

        case BB_CMD_DEMOS_RUN: {
            const bb_demo_info_t *demo = bb_demo_find(opts.demo_name);
            if (!demo) {
                fprintf(stderr, "bugbuster: unknown demo '%s'. Run 'bugbuster demos list'.\n", opts.demo_name);
                return 2;
            }
            char resolved[BB_MAX_PATH];
            if (bb_resolve_project_path(demo->source_relpath, resolved, sizeof(resolved)) != 0) {
                fprintf(stderr, "bugbuster: demo source not found: %s\n", demo->source_relpath);
                return 1;
            }
            printf("=== Running Demo: %s ===\n", demo->name);
            printf("Expected Mechanism : %s\n", demo->expected_mechanism);
            printf("Expected Result    : %s\n", demo->expected_result);
            return run_investigation(&opts, resolved);
        }

        default:
            print_usage();
            return 2;
    }
}
