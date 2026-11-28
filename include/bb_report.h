#ifndef BB_REPORT_H
#define BB_REPORT_H

#include "bb_analyzer.h"
#include "bb_logger.h"
#include "bb_memory.h"
#include "bb_process.h"
#include "bb_tracer.h"
#include "bugbuster.h"

typedef struct {
    char case_id[64];
    char source_path[BB_MAX_PATH];
    char run_dir[BB_MAX_PATH];
    char started_iso[64];
    bb_mode_t mode;
    bb_toolchain_t toolchain;
    bb_compile_result_t compile;
    bb_exec_result_t exec;
} bb_case_metadata_t;

int bb_save_case_metadata(const bb_case_metadata_t *meta, const char *path);
int bb_load_case_metadata(bb_case_metadata_t *meta, const char *path);

int bb_write_summary_json(const char *path,
                          const bb_case_metadata_t *meta,
                          const bb_event_store_t *events,
                          const bb_memory_report_t *mem,
                          const bb_trace_report_t *trace,
                          const bb_analysis_report_t *analysis);

int bb_write_html_report(const char *path,
                         const bb_case_metadata_t *meta,
                         const bb_event_store_t *events,
                         const bb_memory_report_t *mem,
                         const bb_trace_report_t *trace,
                         const bb_analysis_report_t *analysis,
                         const char *stdout_text,
                         const char *stderr_text,
                         const char *build_text);

#endif /* BB_REPORT_H */
