#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "bb_analyzer.h"
#include "bugbuster.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bb_analysis_init(bb_analysis_report_t *rep) {
    if (!rep) return;
    memset(rep, 0, sizeof(*rep));
}

void bb_analysis_free(bb_analysis_report_t *rep) {
    if (!rep) return;
    free(rep->findings);
    memset(rep, 0, sizeof(*rep));
}

int bb_analysis_add_finding(bb_analysis_report_t *rep, const bb_finding_t *f) {
    if (!rep || !f) return -1;
    if (rep->finding_count >= rep->finding_cap) {
        size_t nc = rep->finding_cap == 0 ? 16 : rep->finding_cap * 2;
        bb_finding_t *arr = (bb_finding_t *)realloc(rep->findings, nc * sizeof(bb_finding_t));
        if (!arr) return -1;
        rep->findings = arr;
        rep->finding_cap = nc;
    }
    bb_finding_t copy = *f;
    copy.finding_id = (uint64_t)(rep->finding_count + 1);
    rep->findings[rep->finding_count++] = copy;

    if (copy.confidence == BB_CONF_CONFIRMED) rep->confirmed_count++;
    else if (copy.confidence == BB_CONF_SUSPECTED) rep->suspected_count++;
    else rep->info_count++;
    return 0;
}

const char *bb_category_to_str(bb_category_t cat) {
    switch (cat) {
        case BB_CAT_MEMORY_LEAK:        return "MEMORY_LEAK";
        case BB_CAT_DOUBLE_FREE:        return "DOUBLE_FREE";
        case BB_CAT_INVALID_FREE:       return "INVALID_FREE";
        case BB_CAT_USE_AFTER_FREE:     return "USE_AFTER_FREE";
        case BB_CAT_HEAP_OVERFLOW:      return "HEAP_BUFFER_OVERFLOW";
        case BB_CAT_STACK_OVERFLOW:     return "STACK_BUFFER_OVERFLOW";
        case BB_CAT_INVALID_ACCESS:     return "INVALID_MEMORY_ACCESS";
        case BB_CAT_UNDEFINED_BEHAVIOR: return "UNDEFINED_BEHAVIOR";
        case BB_CAT_PROCESS_CRASH:      return "PROCESS_CRASH";
        case BB_CAT_TIMEOUT:            return "EXECUTION_TIMEOUT";
        case BB_CAT_BUILD_ERROR:        return "BUILD_ERROR";
        case BB_CAT_CLEAN_RUN:          return "CLEAN_EXECUTION";
        case BB_CAT_EXEC_ERROR:         return "EXECUTION_ERROR";
        case BB_CAT_NONZERO_EXIT:      return "NONZERO_EXIT";
        default:                        return "UNKNOWN";
    }
}

const char *bb_severity_to_str(bb_severity_t sev) {
    switch (sev) {
        case BB_SEV_CRITICAL: return "CRITICAL";
        case BB_SEV_HIGH:     return "HIGH";
        case BB_SEV_MEDIUM:   return "MEDIUM";
        case BB_SEV_LOW:      return "LOW";
        case BB_SEV_INFO:     return "INFO";
        default:              return "INFO";
    }
}

const char *bb_confidence_to_str(bb_confidence_t conf) {
    switch (conf) {
        case BB_CONF_CONFIRMED: return "CONFIRMED";
        case BB_CONF_SUSPECTED: return "SUSPECTED";
        case BB_CONF_INFO:      return "INFORMATIONAL";
        default:                return "INFORMATIONAL";
    }
}

static bool parse_hex_addr(const char *s, uint64_t *out) {
    if (!s || !out) return false;
    const char *p = strstr(s, "0x");
    if (!p) return false;
    char *endp = NULL;
    uint64_t val = (uint64_t)strtoull(p, &endp, 16);
    if (endp == p) return false;
    *out = val;
    return true;
}

/* Parse stack frame like: "    #0 0x104a in func_name /path/file.c:42:10" */
static bool parse_asan_frame(const char *line, char *func_out, size_t func_cap,
                             char *file_out, size_t file_cap, int *line_out, int *col_out) {
    const char *p = line;
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p != '#') return false;

    const char *in_kw = strstr(p, " in ");
    if (!in_kw) return false;
    const char *fn_start = in_kw + 4;
    const char *fn_end = fn_start;
    while (*fn_end && !isspace((unsigned char)*fn_end)) fn_end++;

    size_t fn_len = (size_t)(fn_end - fn_start);
    if (fn_len >= func_cap) fn_len = func_cap - 1;
    memcpy(func_out, fn_start, fn_len);
    func_out[fn_len] = '\0';

    /* Ignore sanitizer internal frames */
    if (strncmp(func_out, "__interceptor_", 14) == 0 ||
        strncmp(func_out, "__asan_", 7) == 0 ||
        strncmp(func_out, "wrap_", 5) == 0 ||
        strcmp(func_out, "free") == 0 ||
        strcmp(func_out, "malloc") == 0) {
        return false;
    }

    const char *loc = fn_end;
    while (*loc && isspace((unsigned char)*loc)) loc++;
    if (*loc == '\0' || *loc == '(') {
        return true;
    }

    /* Extract file:line[:col] */
    char loc_buf[512];
    bb_strlcpy(loc_buf, loc, sizeof(loc_buf));
    /* Trim trailing whitespace */
    size_t l = strlen(loc_buf);
    while (l > 0 && isspace((unsigned char)loc_buf[l - 1])) {
        loc_buf[--l] = '\0';
    }
    /* Parse from right for :col and :line */
    char *last_colon = strrchr(loc_buf, ':');
    if (last_colon && isdigit((unsigned char)last_colon[1])) {
        int val1 = atoi(last_colon + 1);
        *last_colon = '\0';
        char *prev_colon = strrchr(loc_buf, ':');
        if (prev_colon && isdigit((unsigned char)prev_colon[1])) {
            *line_out = atoi(prev_colon + 1);
            *col_out = val1;
            *prev_colon = '\0';
        } else {
            *line_out = val1;
            *col_out = 0;
        }
        bb_strlcpy(file_out, loc_buf, file_cap);
    }
    return true;
}

static bool is_user_source_file(const char *file) {
    if (!file || file[0] == '\0') return false;
    if (strstr(file, "runtime.c") != NULL) return false;
    if (strstr(file, "/usr/lib/") != NULL) return false;
    if (strstr(file, "libclang_rt") != NULL) return false;
    return true;
}

static void populate_guidance(bb_finding_t *f) {
    switch (f->category) {
        case BB_CAT_USE_AFTER_FREE:
            bb_strlcpy(f->explanation,
                       "Memory was accessed after it had already been released via free/BB_FREE. "
                       "Dangling pointers can read stale data or corrupt newly allocated objects.",
                       sizeof(f->explanation));
            bb_strlcpy(f->remediation,
                       "Set pointers to NULL immediately after freeing, avoid keeping aliases past object lifetime, "
                       "and establish clear single-owner deallocation.",
                       sizeof(f->remediation));
            break;
        case BB_CAT_HEAP_OVERFLOW:
            bb_strlcpy(f->explanation,
                       "The program read or wrote outside the bounds of a dynamically allocated heap buffer.",
                       sizeof(f->explanation));
            bb_strlcpy(f->remediation,
                       "Validate buffer sizes before indexing or copying, track capacity alongside pointers, "
                       "and use bounded copy routines.",
                       sizeof(f->remediation));
            break;
        case BB_CAT_STACK_OVERFLOW:
            bb_strlcpy(f->explanation,
                       "The program accessed memory beyond the boundaries of a stack-allocated local variable or array.",
                       sizeof(f->explanation));
            bb_strlcpy(f->remediation,
                       "Check loop bounds and array indices against sizeof(array)/sizeof(array[0]) before writing.",
                       sizeof(f->remediation));
            break;
        case BB_CAT_DOUBLE_FREE:
            bb_strlcpy(f->explanation,
                       "The same heap address was passed to free()/BB_FREE() more than once.",
                       sizeof(f->explanation));
            bb_strlcpy(f->remediation,
                       "Assign freed pointers to NULL immediately and ensure only one ownership path frees each block.",
                       sizeof(f->remediation));
            break;
        case BB_CAT_INVALID_FREE:
            bb_strlcpy(f->explanation,
                       "free()/BB_FREE() was called on an address that is not a valid active heap allocation.",
                       sizeof(f->explanation));
            bb_strlcpy(f->remediation,
                       "Only pass pointers originally returned by malloc/calloc/realloc (and not offset pointers or stack addresses) to free().",
                       sizeof(f->remediation));
            break;
        case BB_CAT_MEMORY_LEAK:
            bb_strlcpy(f->explanation,
                       "Heap memory remained allocated without a matching free before program termination.",
                       sizeof(f->explanation));
            bb_strlcpy(f->remediation,
                       "Ensure every allocation path has a corresponding free/BB_FREE on all normal and error-return branches.",
                       sizeof(f->remediation));
            break;
        case BB_CAT_INVALID_ACCESS:
            bb_strlcpy(f->explanation,
                       "An invalid memory dereference (such as NULL pointer or unmapped address access) occurred.",
                       sizeof(f->explanation));
            bb_strlcpy(f->remediation,
                       "Check pointers for NULL and validate indices/offsets before dereferencing.",
                       sizeof(f->remediation));
            break;
        case BB_CAT_UNDEFINED_BEHAVIOR:
            bb_strlcpy(f->explanation,
                       "UndefinedBehaviorSanitizer observed an operation violating C language rules.",
                       sizeof(f->explanation));
            bb_strlcpy(f->remediation,
                       "Add explicit range, overflow, alignment, or NULL checks before performing the operation.",
                       sizeof(f->remediation));
            break;
        default:
            break;
    }
}

int bb_analyzer_parse_sanitizers(const char *stderr_text, bb_analysis_report_t *raw_findings) {
    if (!stderr_text || !raw_findings) return -1;

    char *copy = strdup(stderr_text);
    if (!copy) return -1;

    bb_finding_t cur;
    bool in_asan = false;
    int asan_section = 0; /* 0 = primary, 1 = freed-by, 2 = alloc-by */
    bool primary_loc_set = false;
    bool free_loc_set = false;
    bool alloc_loc_set = false;
    memset(&cur, 0, sizeof(cur));

    char *saveptr = NULL;
    for (char *line = strtok_r(copy, "\n", &saveptr); line != NULL; line = strtok_r(NULL, "\n", &saveptr)) {
        /* 1. UBSan single-line diagnostics: path/file.c:line:col: runtime error: ... */
        const char *ub_kw = strstr(line, ": runtime error: ");
        if (ub_kw != NULL && !in_asan) {
            bb_finding_t uf;
            memset(&uf, 0, sizeof(uf));
            uf.category = BB_CAT_UNDEFINED_BEHAVIOR;
            uf.severity = BB_SEV_HIGH;
            uf.confidence = BB_CONF_CONFIRMED;
            bb_strlcpy(uf.title, ub_kw + 2, sizeof(uf.title));
            bb_strlcpy(uf.evidence, line, sizeof(uf.evidence));
            bb_strlcpy(uf.confidence_reason,
                       "CONFIRMED directly by UndefinedBehaviorSanitizer runtime check.",
                       sizeof(uf.confidence_reason));

            /* Extract file:line:col before ": runtime error:" */
            size_t prefix_len = (size_t)(ub_kw - line);
            char prefix[300];
            if (prefix_len >= sizeof(prefix)) prefix_len = sizeof(prefix) - 1;
            memcpy(prefix, line, prefix_len);
            prefix[prefix_len] = '\0';

            char *c2 = strrchr(prefix, ':');
            if (c2 && isdigit((unsigned char)c2[1])) {
                uf.source_col = atoi(c2 + 1);
                *c2 = '\0';
                char *c1 = strrchr(prefix, ':');
                if (c1 && isdigit((unsigned char)c1[1])) {
                    uf.source_line = atoi(c1 + 1);
                    *c1 = '\0';
                }
            }
            bb_strlcpy(uf.source_file, prefix, sizeof(uf.source_file));
            populate_guidance(&uf);
            bb_analysis_add_finding(raw_findings, &uf);
            continue;
        }

        /* 2. AddressSanitizer / LeakSanitizer header */
        const char *asan_err = strstr(line, "ERROR: AddressSanitizer:");
        const char *lsan_err = strstr(line, "ERROR: LeakSanitizer:");
        if (asan_err || lsan_err) {
            if (in_asan) {
                populate_guidance(&cur);
                bb_analysis_add_finding(raw_findings, &cur);
            }
            memset(&cur, 0, sizeof(cur));
            in_asan = true;
            asan_section = 0;
            primary_loc_set = false;
            free_loc_set = false;
            alloc_loc_set = false;
            cur.confidence = BB_CONF_CONFIRMED;
            bb_strlcpy(cur.evidence, line, sizeof(cur.evidence));

            if (lsan_err || strstr(line, "detected memory leaks")) {
                cur.category = BB_CAT_MEMORY_LEAK;
                cur.severity = BB_SEV_MEDIUM;
                bb_strlcpy(cur.title, "LeakSanitizer detected memory leak(s)", sizeof(cur.title));
                bb_strlcpy(cur.confidence_reason, "CONFIRMED directly by LeakSanitizer.", sizeof(cur.confidence_reason));
            } else if (strstr(line, "heap-use-after-free")) {
                cur.category = BB_CAT_USE_AFTER_FREE;
                cur.severity = BB_SEV_CRITICAL;
                bb_strlcpy(cur.title, "AddressSanitizer: heap-use-after-free", sizeof(cur.title));
                bb_strlcpy(cur.confidence_reason, "CONFIRMED directly by AddressSanitizer shadow memory.", sizeof(cur.confidence_reason));
            } else if (strstr(line, "heap-buffer-overflow")) {
                cur.category = BB_CAT_HEAP_OVERFLOW;
                cur.severity = BB_SEV_CRITICAL;
                bb_strlcpy(cur.title, "AddressSanitizer: heap-buffer-overflow", sizeof(cur.title));
                bb_strlcpy(cur.confidence_reason, "CONFIRMED directly by AddressSanitizer redzone check.", sizeof(cur.confidence_reason));
            } else if (strstr(line, "stack-buffer-overflow")) {
                cur.category = BB_CAT_STACK_OVERFLOW;
                cur.severity = BB_SEV_CRITICAL;
                bb_strlcpy(cur.title, "AddressSanitizer: stack-buffer-overflow", sizeof(cur.title));
                bb_strlcpy(cur.confidence_reason, "CONFIRMED directly by AddressSanitizer stack redzone check.", sizeof(cur.confidence_reason));
            } else if (strstr(line, "attempting double-free")) {
                cur.category = BB_CAT_DOUBLE_FREE;
                cur.severity = BB_SEV_HIGH;
                bb_strlcpy(cur.title, "AddressSanitizer: double-free", sizeof(cur.title));
                bb_strlcpy(cur.confidence_reason, "CONFIRMED directly by AddressSanitizer allocator.", sizeof(cur.confidence_reason));
                parse_hex_addr(line, &cur.target_addr);
            } else if (strstr(line, "attempting free on address which was not malloc")) {
                cur.category = BB_CAT_INVALID_FREE;
                cur.severity = BB_SEV_HIGH;
                bb_strlcpy(cur.title, "AddressSanitizer: invalid free on non-heap/unallocated pointer", sizeof(cur.title));
                bb_strlcpy(cur.confidence_reason, "CONFIRMED directly by AddressSanitizer allocator.", sizeof(cur.confidence_reason));
                parse_hex_addr(line, &cur.target_addr);
            } else if (strstr(line, "SEGV") || strstr(line, "BUS") || strstr(line, "unknown-crash")) {
                cur.category = BB_CAT_INVALID_ACCESS;
                cur.severity = BB_SEV_CRITICAL;
                bb_strlcpy(cur.title, "AddressSanitizer: invalid memory access / SEGV", sizeof(cur.title));
                bb_strlcpy(cur.confidence_reason, "CONFIRMED directly by AddressSanitizer fault handler.", sizeof(cur.confidence_reason));
            } else {
                cur.category = BB_CAT_INVALID_ACCESS;
                cur.severity = BB_SEV_HIGH;
                bb_strlcpy(cur.title, asan_err ? asan_err : lsan_err, sizeof(cur.title));
                bb_strlcpy(cur.confidence_reason, "CONFIRMED directly by AddressSanitizer.", sizeof(cur.confidence_reason));
            }

            if (cur.target_addr == 0) {
                const char *on_addr = strstr(line, "on address ");
                if (on_addr) parse_hex_addr(on_addr, &cur.target_addr);
            }
            continue;
        }

        if (in_asan) {
            size_t elen = strlen(cur.evidence);
            if (elen + strlen(line) + 2 < sizeof(cur.evidence)) {
                snprintf(cur.evidence + elen, sizeof(cur.evidence) - elen, "\n%s", line);
            }

            if (cur.target_addr == 0 && (strstr(line, "READ of size") || strstr(line, "WRITE of size") || strstr(line, "is located"))) {
                parse_hex_addr(line, &cur.target_addr);
            }
            if (strstr(line, "freed by thread")) {
                asan_section = 1;
                continue;
            }
            if (strstr(line, "previously allocated by thread")) {
                asan_section = 2;
                continue;
            }

            char fn[128] = {0};
            char fl[256] = {0};
            int ln = 0, cl = 0;
            if (parse_asan_frame(line, fn, sizeof(fn), fl, sizeof(fl), &ln, &cl)) {
                if (asan_section == 0 && !primary_loc_set && is_user_source_file(fl)) {
                    bb_strlcpy(cur.function_name, fn, sizeof(cur.function_name));
                    bb_strlcpy(cur.source_file, fl, sizeof(cur.source_file));
                    cur.source_line = ln;
                    cur.source_col = cl;
                    primary_loc_set = true;
                } else if (asan_section == 1 && !free_loc_set && is_user_source_file(fl)) {
                    snprintf(cur.aux_free_site, sizeof(cur.aux_free_site), "%s() at %s:%d", fn, bb_path_basename(fl), ln);
                    free_loc_set = true;
                } else if (asan_section == 2 && !alloc_loc_set && is_user_source_file(fl)) {
                    snprintf(cur.aux_alloc_site, sizeof(cur.aux_alloc_site), "%s() at %s:%d", fn, bb_path_basename(fl), ln);
                    alloc_loc_set = true;
                }
            }

            if (strstr(line, "SUMMARY: AddressSanitizer:") || strstr(line, "SUMMARY: LeakSanitizer:")) {
                populate_guidance(&cur);
                bb_analysis_add_finding(raw_findings, &cur);
                in_asan = false;
                memset(&cur, 0, sizeof(cur));
            }
        }
    }

    if (in_asan) {
        populate_guidance(&cur);
        bb_analysis_add_finding(raw_findings, &cur);
    }

    free(copy);
    return 0;
}
