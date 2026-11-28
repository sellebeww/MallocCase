#ifndef BB_ANALYZER_H
#define BB_ANALYZER_H

#include "bb_logger.h"
#include "bb_memory.h"
#include "bb_process.h"
#include "bb_tracer.h"
#include "bugbuster.h"
#include <stddef.h>
#include <stdint.h>

#define BB_MAX_CAUSAL_STEPS 32

typedef struct {
    uint32_t step_num;
    uint64_t event_seq;
    uint64_t timestamp_ns;
    char tag[32];
    char summary[512];
} bb_causal_step_t;

typedef struct {
    uint64_t finding_id;
    bb_category_t category;
    bb_severity_t severity;
    bb_confidence_t confidence;
    char source_file[256];
    int source_line;
    int source_col;
    char function_name[128];
    uint64_t event_seq;
    uint64_t related_alloc_id;
    uint64_t target_addr;
    char title[256];
    char evidence[2048];
    char explanation[1024];
    char remediation[1024];
    char confidence_reason[512];
    char aux_alloc_site[256];
    char aux_free_site[256];
    bb_causal_step_t chain[BB_MAX_CAUSAL_STEPS];
    size_t chain_count;
} bb_finding_t;

typedef struct {
    bb_finding_t *findings;
    size_t finding_count;
    size_t finding_cap;
    size_t confirmed_count;
    size_t suspected_count;
    size_t info_count;
} bb_analysis_report_t;

void bb_analysis_init(bb_analysis_report_t *rep);
void bb_analysis_free(bb_analysis_report_t *rep);
int bb_analysis_add_finding(bb_analysis_report_t *rep, const bb_finding_t *f);

int bb_analyzer_parse_sanitizers(const char *stderr_text, bb_analysis_report_t *raw_findings);

int bb_causal_investigate(bb_analysis_report_t *out,
                          const bb_analysis_report_t *sanitizer_findings,
                          const bb_event_store_t *events,
                          const bb_memory_report_t *mem,
                          const bb_trace_report_t *trace,
                          const bb_exec_result_t *exec_res,
                          const bb_compile_result_t *comp_res,
                          bb_mode_t mode);

const char *bb_category_to_str(bb_category_t cat);
const char *bb_severity_to_str(bb_severity_t sev);
const char *bb_confidence_to_str(bb_confidence_t conf);

#endif /* BB_ANALYZER_H */
