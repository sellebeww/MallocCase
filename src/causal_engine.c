#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "bb_analyzer.h"
#include "bugbuster.h"

#include <stdio.h>
#include <string.h>

static void add_step(bb_finding_t *f, uint64_t seq, uint64_t ts_ns, const char *tag, const char *summary) {
    if (!f || f->chain_count >= BB_MAX_CAUSAL_STEPS) return;
    bb_causal_step_t *st = &f->chain[f->chain_count++];
    st->step_num = (uint32_t)f->chain_count;
    st->event_seq = seq;
    st->timestamp_ns = ts_ns;
    bb_strlcpy(st->tag, tag ? tag : "EVENT", sizeof(st->tag));
    bb_strlcpy(st->summary, summary ? summary : "", sizeof(st->summary));
}

static const bb_alloc_record_t *correlate_allocation(const bb_memory_report_t *mem,
                                                     uint64_t target_addr,
                                                     const char *aux_alloc_site) {
    if (!mem || mem->record_count == 0) return NULL;
    if (target_addr != 0) {
        const bb_alloc_record_t *by_addr = bb_memory_find_by_addr(mem, target_addr);
        if (by_addr) return by_addr;
    }
    if (aux_alloc_site && aux_alloc_site[0] != '\0') {
        for (size_t i = mem->record_count; i > 0; i--) {
            const bb_alloc_record_t *r = &mem->records[i - 1];
            char site_buf[320];
            snprintf(site_buf, sizeof(site_buf), "%s:%d", bb_path_basename(r->file), r->line);
            if (strstr(aux_alloc_site, site_buf) != NULL) {
                return r;
            }
        }
    }
    return NULL;
}

static bool has_confirmed_category(const bb_analysis_report_t *rep, bb_category_t cat, uint64_t addr) {
    for (size_t i = 0; i < rep->finding_count; i++) {
        const bb_finding_t *f = &rep->findings[i];
        if (f->confidence == BB_CONF_CONFIRMED && f->category == cat) {
            if (addr == 0 || f->target_addr == 0 || f->target_addr == addr) {
                return true;
            }
        }
    }
    return false;
}

static const char *signal_name_str(int sig) {
    switch (sig) {
        case 11: return "SIGSEGV (Segmentation fault)";
        case 6:  return "SIGABRT (Abort)";
        case 10: return "SIGBUS (Bus error)";
        case 8:  return "SIGFPE (Floating point exception)";
        case 4:  return "SIGILL (Illegal instruction)";
        case 15: return "SIGTERM (Terminated)";
        case 9:  return "SIGKILL (Killed)";
        default: return "Fatal Signal";
    }
}

int bb_causal_investigate(bb_analysis_report_t *out,
                          const bb_analysis_report_t *sanitizer_findings,
                          const bb_event_store_t *events,
                          const bb_memory_report_t *mem,
                          const bb_trace_report_t *trace,
                          const bb_exec_result_t *exec_res,
                          const bb_compile_result_t *comp_res,
                          bb_mode_t mode) {
    if (!out) return -1;

    /* 1. Compilation failure */
    if (comp_res && !comp_res->success) {
        bb_finding_t bf;
        memset(&bf, 0, sizeof(bf));
        bf.category = BB_CAT_BUILD_ERROR;
        bf.severity = BB_SEV_CRITICAL;
        bf.confidence = BB_CONF_CONFIRMED;
        bb_strlcpy(bf.title, "Target program failed to compile", sizeof(bf.title));
        snprintf(bf.evidence, sizeof(bf.evidence), "Compiler command: %s (exit code %d). Inspect build.log for details.",
                 comp_res->command_line, comp_res->exit_code);
        bb_strlcpy(bf.explanation, "The C compiler rejected the source file before execution could begin.", sizeof(bf.explanation));
        bb_strlcpy(bf.remediation, "Fix the syntax, type, or linkage errors reported in build.log and re-run BUGBUSTER.", sizeof(bf.remediation));
        bb_strlcpy(bf.confidence_reason, "CONFIRMED by non-zero compiler exit status.", sizeof(bf.confidence_reason));
        add_step(&bf, 0, 0, "BUILD", "Compiler exited with non-zero status; runtime investigation skipped.");
        bb_analysis_add_finding(out, &bf);
        return 0;
    }

    if (exec_res && exec_res->harness_error) {
        bb_finding_t finding = {0};
        finding.category = BB_CAT_EXEC_ERROR;
        finding.severity = BB_SEV_HIGH;
        finding.confidence = BB_CONF_CONFIRMED;
        bb_strlcpy(finding.title, "BUGBUSTER could not execute or monitor the target", sizeof(finding.title));
        bb_strlcpy(finding.evidence, strerror(exec_res->harness_error), sizeof(finding.evidence));
        bb_strlcpy(finding.remediation, "Check the target binary and run directory permissions, then retry.",
                   sizeof(finding.remediation));
        bb_analysis_add_finding(out, &finding);
        return 0;
    }

    /* 2. Correlate sanitizer-confirmed findings with tracked events & call stacks */
    if (sanitizer_findings) {
        for (size_t i = 0; i < sanitizer_findings->finding_count; i++) {
            bb_finding_t f = sanitizer_findings->findings[i];
            const bb_alloc_record_t *rec = correlate_allocation(mem, f.target_addr, f.aux_alloc_site);

            if (rec) {
                f.related_alloc_id = rec->alloc_id;
                f.event_seq = rec->free_event_seq != 0 ? rec->free_event_seq : rec->alloc_event_seq;

                char step_buf[512];
                if (rec->call_path[0] != '\0') {
                    snprintf(step_buf, sizeof(step_buf), "Call path reached allocation: %s", rec->call_path);
                    add_step(&f, rec->alloc_event_seq, rec->alloc_ts_ns, "CALL_PATH", step_buf);
                }
                snprintf(step_buf, sizeof(step_buf),
                         "Allocation #%llu (%llu bytes at 0x%llx) created by %s() at %s:%d",
                         (unsigned long long)rec->alloc_id,
                         (unsigned long long)rec->size,
                         (unsigned long long)rec->address,
                         rec->func[0] ? rec->func : "unknown",
                         bb_path_basename(rec->file), rec->line);
                add_step(&f, rec->alloc_event_seq, rec->alloc_ts_ns, "ALLOC", step_buf);

                if (rec->status == BB_ALLOC_FREED) {
                    snprintf(step_buf, sizeof(step_buf),
                             "Allocation #%llu (0x%llx) freed by %s() at %s:%d (lifetime %.3f ms)",
                             (unsigned long long)rec->alloc_id,
                             (unsigned long long)rec->address,
                             rec->freed_func[0] ? rec->freed_func : "unknown",
                             bb_path_basename(rec->freed_file), rec->freed_line,
                             (double)rec->lifetime_ns / 1e6);
                    add_step(&f, rec->free_event_seq, rec->free_ts_ns, "FREE", step_buf);
                }

                snprintf(step_buf, sizeof(step_buf),
                         "Sanitizer confirmed %s at %s:%d%s%s",
                         bb_category_to_str(f.category),
                         f.source_file[0] ? bb_path_basename(f.source_file) : "unknown",
                         f.source_line,
                         f.function_name[0] ? " in " : "",
                         f.function_name[0] ? f.function_name : "");
                add_step(&f, 0, 0, "FAULT", step_buf);

                snprintf(f.confidence_reason, sizeof(f.confidence_reason),
                         "CONFIRMED by sanitizer; causally correlated to tracked BB_* allocation #%llu (0x%llx).",
                         (unsigned long long)rec->alloc_id, (unsigned long long)rec->address);
            } else {
                char step_buf[512];
                if (f.aux_alloc_site[0] != '\0') {
                    snprintf(step_buf, sizeof(step_buf), "Sanitizer reported prior allocation at %s", f.aux_alloc_site);
                    add_step(&f, 0, 0, "ALLOC_SITE", step_buf);
                }
                if (f.aux_free_site[0] != '\0') {
                    snprintf(step_buf, sizeof(step_buf), "Sanitizer reported prior deallocation at %s", f.aux_free_site);
                    add_step(&f, 0, 0, "FREE_SITE", step_buf);
                }
                if (trace && trace->node_count > 0 && f.function_name[0] != '\0') {
                    for (size_t n = trace->node_count; n > 0; n--) {
                        if (strcmp(trace->nodes[n - 1].func_name, f.function_name) == 0) {
                            char cpath[512];
                            bb_tracer_call_path_at_seq(trace, trace->nodes[n - 1].enter_seq, cpath, sizeof(cpath));
                            if (cpath[0] != '\0') {
                                snprintf(step_buf, sizeof(step_buf), "Observed call stack at fault function: %s", cpath);
                                add_step(&f, trace->nodes[n - 1].enter_seq, trace->nodes[n - 1].enter_ts_ns, "CALL_PATH", step_buf);
                            }
                            break;
                        }
                    }
                }
                snprintf(step_buf, sizeof(step_buf),
                         "Sanitizer reported %s at %s:%d (%s)",
                         bb_category_to_str(f.category),
                         f.source_file[0] ? bb_path_basename(f.source_file) : "unknown",
                         f.source_line,
                         f.function_name[0] ? f.function_name : "unknown");
                add_step(&f, 0, 0, "FAULT", step_buf);
            }

            bb_analysis_add_finding(out, &f);
        }
    }

    /* 3. Explicit instrumentation warnings (double_free, invalid_free, realloc_failed, overflow) */
    if (mem) {
        for (size_t i = 0; i < mem->warning_count; i++) {
            const bb_mem_warning_t *w = &mem->warnings[i];
            if (strcmp(w->kind, "trace_limit") == 0) {
                continue;
            }
            bb_finding_t f;
            memset(&f, 0, sizeof(f));
            f.confidence = BB_CONF_SUSPECTED;
            f.event_seq = w->event_seq;
            f.related_alloc_id = w->related_alloc_id;
            f.target_addr = w->address;
            bb_strlcpy(f.source_file, w->file, sizeof(f.source_file));
            f.source_line = w->line;
            bb_strlcpy(f.function_name, w->func, sizeof(f.function_name));

            if (strcmp(w->kind, "double_free") == 0) {
                if (has_confirmed_category(out, BB_CAT_DOUBLE_FREE, w->address)) {
                    continue;
                }
                f.category = BB_CAT_DOUBLE_FREE;
                f.severity = BB_SEV_HIGH;
                bb_strlcpy(f.title, "Controlled BB_FREE intercepted duplicate deallocation", sizeof(f.title));
                bb_strlcpy(f.evidence, w->detail, sizeof(f.evidence));
                bb_strlcpy(f.explanation,
                           "BUGBUSTER's tracked allocator registry detected a second BB_FREE() on an allocation already marked FREED and prevented passing the duplicate pointer to free().",
                           sizeof(f.explanation));
                bb_strlcpy(f.remediation, "Set pointers to NULL after BB_FREE() and eliminate duplicate cleanup paths.", sizeof(f.remediation));
                bb_strlcpy(f.confidence_reason,
                           "SUSPECTED via explicit BB_* memory instrumentation (classified SUSPECTED because raw malloc/free outside BB_* is not observed).",
                           sizeof(f.confidence_reason));

                const bb_alloc_record_t *rec = bb_memory_find_by_id(mem, w->related_alloc_id);
                if (rec) {
                    char sb[512];
                    snprintf(sb, sizeof(sb), "Alloc #%llu (%llu B at 0x%llx) created in %s() at %s:%d",
                             (unsigned long long)rec->alloc_id, (unsigned long long)rec->size,
                             (unsigned long long)rec->address, rec->func, bb_path_basename(rec->file), rec->line);
                    add_step(&f, rec->alloc_event_seq, rec->alloc_ts_ns, "ALLOC", sb);
                    snprintf(sb, sizeof(sb), "First BB_FREE released alloc #%llu in %s() at %s:%d",
                             (unsigned long long)rec->alloc_id, rec->freed_func, bb_path_basename(rec->freed_file), rec->freed_line);
                    add_step(&f, rec->free_event_seq, rec->free_ts_ns, "FREE_1", sb);
                }
                char sb2[512];
                snprintf(sb2, sizeof(sb2), "Duplicate BB_FREE attempted in %s() at %s:%d (intercepted safely)",
                         w->func, bb_path_basename(w->file), w->line);
                add_step(&f, w->event_seq, w->timestamp_ns, "FREE_2", sb2);
                bb_analysis_add_finding(out, &f);
            } else if (strcmp(w->kind, "invalid_free") == 0) {
                if (has_confirmed_category(out, BB_CAT_INVALID_FREE, w->address)) {
                    continue;
                }
                f.category = BB_CAT_INVALID_FREE;
                f.severity = BB_SEV_HIGH;
                bb_strlcpy(f.title, "Controlled BB_FREE intercepted invalid/untracked pointer", sizeof(f.title));
                bb_strlcpy(f.evidence, w->detail, sizeof(f.evidence));
                bb_strlcpy(f.explanation,
                           "BB_FREE() received an address not present in the active tracked allocation table.",
                           sizeof(f.explanation));
                bb_strlcpy(f.remediation, "Verify pointer provenance; do not free stack pointers, offset pointers, or raw malloc pointers through BB_FREE unless allocated with BB_MALLOC.", sizeof(f.remediation));
                bb_strlcpy(f.confidence_reason,
                           "SUSPECTED via explicit BB_* instrumentation (pointer could originate from untracked raw malloc or be invalid).",
                           sizeof(f.confidence_reason));
                char sb[512];
                snprintf(sb, sizeof(sb), "BB_FREE(0x%llx) called in %s() at %s:%d with no active tracked record",
                         (unsigned long long)w->address, w->func, bb_path_basename(w->file), w->line);
                add_step(&f, w->event_seq, w->timestamp_ns, "WARN", sb);
                bb_analysis_add_finding(out, &f);
            } else if (strcmp(w->kind, "realloc_failed") == 0 || strcmp(w->kind, "alloc_failed") == 0 || strcmp(w->kind, "integer_overflow") == 0) {
                f.category = BB_CAT_INVALID_ACCESS;
                f.severity = BB_SEV_MEDIUM;
                snprintf(f.title, sizeof(f.title), "Memory warning (%s) in %s()", w->kind, w->func);
                bb_strlcpy(f.evidence, w->detail, sizeof(f.evidence));
                bb_strlcpy(f.explanation, "An allocation or reallocation anomaly occurred at runtime.", sizeof(f.explanation));
                bb_strlcpy(f.remediation, "Validate requested sizes and handle NULL return values gracefully.", sizeof(f.remediation));
                bb_strlcpy(f.confidence_reason, "SUSPECTED via explicit BB_* runtime check.", sizeof(f.confidence_reason));
                add_step(&f, w->event_seq, w->timestamp_ns, "WARN", w->detail);
                bb_analysis_add_finding(out, &f);
            }
        }

        /* 4. Tracked memory leak suspects */
        if (!has_confirmed_category(out, BB_CAT_MEMORY_LEAK, 0)) {
            for (size_t i = 0; i < mem->record_count; i++) {
                const bb_alloc_record_t *r = &mem->records[i];
                if (r->status != BB_ALLOC_LEAK_SUSPECT) continue;

                bb_finding_t f;
                memset(&f, 0, sizeof(f));
                f.category = BB_CAT_MEMORY_LEAK;
                f.severity = BB_SEV_MEDIUM;
                f.confidence = BB_CONF_SUSPECTED;
                f.event_seq = r->alloc_event_seq;
                f.related_alloc_id = r->alloc_id;
                f.target_addr = r->address;
                bb_strlcpy(f.source_file, r->file, sizeof(f.source_file));
                f.source_line = r->line;
                bb_strlcpy(f.function_name, r->func, sizeof(f.function_name));
                snprintf(f.title, sizeof(f.title),
                         "Unfreed tracked allocation #%llu (%llu bytes)",
                         (unsigned long long)r->alloc_id, (unsigned long long)r->size);
                snprintf(f.evidence, sizeof(f.evidence),
                         "Allocation #%llu (0x%llx, %llu bytes) allocated in %s() at %s:%d remained ACTIVE when execution ended; no matching BB_FREE() event was logged.",
                         (unsigned long long)r->alloc_id, (unsigned long long)r->address,
                         (unsigned long long)r->size, r->func, bb_path_basename(r->file), r->line);
                bb_strlcpy(f.explanation,
                           "A tracked heap allocation outlived the program without a recorded deallocation.",
                           sizeof(f.explanation));
                bb_strlcpy(f.remediation,
                           "Release the allocation with BB_FREE() along every exit path once it is no longer needed.",
                           sizeof(f.remediation));
                bb_strlcpy(f.confidence_reason,
                           "SUSPECTED via explicit BB_* registry (LeakSanitizer unavailable or did not confirm; could be intentional process-lifetime state or freed via raw free()).",
                           sizeof(f.confidence_reason));

                char sb[512];
                if (r->call_path[0] != '\0') {
                    snprintf(sb, sizeof(sb), "Execution path at allocation: %s", r->call_path);
                    add_step(&f, r->alloc_event_seq, r->alloc_ts_ns, "CALL_PATH", sb);
                }
                snprintf(sb, sizeof(sb), "Alloc #%llu (%llu B at 0x%llx) created in %s() at %s:%d",
                         (unsigned long long)r->alloc_id, (unsigned long long)r->size,
                         (unsigned long long)r->address, r->func, bb_path_basename(r->file), r->line);
                add_step(&f, r->alloc_event_seq, r->alloc_ts_ns, "ALLOC", sb);
                add_step(&f, events && events->count > 0 ? events->items[events->count - 1].seq_id : 0,
                         0, "EXIT", "Program ended with allocation still active (no DEALLOCATION event observed).");
                bb_analysis_add_finding(out, &f);
            }
        }
    }

    /* 5. Timeout or fatal OS signal not already accounted for by sanitizer */
    if (exec_res && exec_res->timed_out) {
        bb_finding_t tf;
        memset(&tf, 0, sizeof(tf));
        tf.category = BB_CAT_TIMEOUT;
        tf.severity = BB_SEV_HIGH;
        tf.confidence = BB_CONF_CONFIRMED;
        bb_strlcpy(tf.title, "Target execution exceeded timeout limit", sizeof(tf.title));
        snprintf(tf.evidence, sizeof(tf.evidence),
                 "Process did not terminate within the configured timeout (elapsed %.2f ms) and was terminated by BUGBUSTER.",
                 (double)exec_res->duration_ns / 1e6);
        bb_strlcpy(tf.explanation, "The target program entered a non-terminating loop, deadlock, or long stall.", sizeof(tf.explanation));
        bb_strlcpy(tf.remediation, "Check loop termination conditions, recursion base cases, or blocking I/O.", sizeof(tf.remediation));
        bb_strlcpy(tf.confidence_reason, "CONFIRMED by BUGBUSTER process watchdog timeout.", sizeof(tf.confidence_reason));
        if (trace && trace->node_count > 0) {
            const bb_call_node_t *last = &trace->nodes[trace->node_count - 1];
            char sb[512];
            snprintf(sb, sizeof(sb), "Last recorded function entry before timeout: %s()", last->func_name);
            add_step(&tf, last->enter_seq, last->enter_ts_ns, "LAST_CALL", sb);
        }
        add_step(&tf, 0, exec_res->duration_ns, "TIMEOUT", "Watchdog sent SIGTERM/SIGKILL to isolated target process.");
        bb_analysis_add_finding(out, &tf);
    } else if (exec_res && exec_res->signaled && out->confirmed_count == 0) {
        bb_finding_t sf;
        memset(&sf, 0, sizeof(sf));
        sf.category = BB_CAT_PROCESS_CRASH;
        sf.severity = BB_SEV_CRITICAL;
        sf.confidence = BB_CONF_CONFIRMED;
        snprintf(sf.title, sizeof(sf.title), "Target terminated abnormally by %s",
                 signal_name_str(exec_res->term_signal));
        snprintf(sf.evidence, sizeof(sf.evidence),
                 "OS waitpid() observed termination via signal %d (%s) in %s mode.",
                 exec_res->term_signal, signal_name_str(exec_res->term_signal), bb_mode_to_str(mode));
        bb_strlcpy(sf.explanation,
                   "The target crashed with a fatal hardware/OS signal. Re-run with '--mode full' or '--mode sanitize' for AddressSanitizer pinpointing.",
                   sizeof(sf.explanation));
        bb_strlcpy(sf.remediation,
                   "Inspect the last active function on the call stack and re-run with AddressSanitizer enabled.",
                   sizeof(sf.remediation));
        bb_strlcpy(sf.confidence_reason, "CONFIRMED by OS process termination status (WIFSIGNALED).", sizeof(sf.confidence_reason));
        if (trace && trace->node_count > 0) {
            for (size_t i = trace->node_count; i > 0; i--) {
                if (!trace->nodes[i - 1].closed) {
                    bb_strlcpy(sf.function_name, trace->nodes[i - 1].func_name, sizeof(sf.function_name));
                    char sb[512];
                    bb_tracer_call_path_at_seq(trace, trace->nodes[i - 1].enter_seq, sb, sizeof(sb));
                    if (sb[0] != '\0') {
                        add_step(&sf, trace->nodes[i - 1].enter_seq, trace->nodes[i - 1].enter_ts_ns, "CALL_STACK", sb);
                    }
                    break;
                }
            }
        }
        add_step(&sf, 0, exec_res->duration_ns, "SIGNAL", signal_name_str(exec_res->term_signal));
        bb_analysis_add_finding(out, &sf);
    }

    if (exec_res && exec_res->exited_normally && !exec_res->timed_out && exec_res->exit_code != 0) {
        bb_finding_t finding = {0};
        finding.category = BB_CAT_NONZERO_EXIT;
        finding.severity = BB_SEV_INFO;
        finding.confidence = BB_CONF_INFO;
        snprintf(finding.title, sizeof(finding.title), "Target exited with code %d", exec_res->exit_code);
        bb_strlcpy(finding.explanation, "The exit code was returned by the target program.",
                   sizeof(finding.explanation));
        bb_strlcpy(finding.remediation, "Check stderr.log and the target's documented exit codes.",
                   sizeof(finding.remediation));
        bb_analysis_add_finding(out, &finding);
    }

    /* 6. Clean baseline after a completed, successful run */
    if (out->finding_count == 0 && exec_res && exec_res->started && exec_res->exited_normally &&
        (!events || events->parse_errors == 0)) {
        bb_finding_t cf;
        memset(&cf, 0, sizeof(cf));
        cf.category = BB_CAT_CLEAN_RUN;
        cf.severity = BB_SEV_INFO;
        cf.confidence = BB_CONF_INFO;
        bb_strlcpy(cf.title, "No memory safety or runtime bugs detected on executed paths", sizeof(cf.title));
        snprintf(cf.evidence, sizeof(cf.evidence),
                 "Exit code %d; %llu tracked allocations (%llu bytes), %llu leaks suspected, 0 sanitizer errors.",
                 exec_res ? exec_res->exit_code : 0,
                 mem ? (unsigned long long)mem->stats.total_alloc_count : 0ULL,
                 mem ? (unsigned long long)mem->stats.total_allocated_bytes : 0ULL,
                 mem ? (unsigned long long)mem->stats.leak_candidate_count : 0ULL);
        bb_strlcpy(cf.explanation,
                   "All observed execution paths completed without triggering sanitizer checks or tracked allocation imbalances.",
                   sizeof(cf.explanation));
        bb_strlcpy(cf.remediation, "None required for the executed test path.", sizeof(cf.remediation));
        bb_strlcpy(cf.confidence_reason,
                   "INFORMATIONAL: dynamic checks only cover paths executed during this run.",
                   sizeof(cf.confidence_reason));
        add_step(&cf, 0, exec_res ? exec_res->duration_ns : 0, "CLEAN", "Program exited normally with balanced tracked heap.");
        bb_analysis_add_finding(out, &cf);
    }

    return 0;
}
