#ifndef BB_TRACER_H
#define BB_TRACER_H

#include "bb_logger.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    int32_t node_id;
    int32_t parent_id;
    uint32_t depth;
    char func_name[128];
    uint64_t func_addr;
    uint64_t enter_seq;
    uint64_t exit_seq;
    uint64_t enter_ts_ns;
    uint64_t exit_ts_ns;
    uint64_t duration_ns;
    bool closed;
    uint32_t alloc_count;
    uint32_t leak_count;
} bb_call_node_t;

typedef struct {
    char func_name[128];
    uint64_t func_addr;
    uint64_t call_count;
    uint64_t total_duration_ns;
    uint64_t min_duration_ns;
    uint64_t max_duration_ns;
    uint32_t alloc_count;
    uint32_t leak_count;
} bb_func_stat_t;

typedef struct {
    bb_call_node_t *nodes;
    size_t node_count;
    size_t node_cap;
    bb_func_stat_t *stats;
    size_t stat_count;
    size_t stat_cap;
    uint32_t max_depth;
    uint32_t unclosed_frames;
    bool truncated_events;
} bb_trace_report_t;

void bb_trace_report_init(bb_trace_report_t *rep);
void bb_trace_report_free(bb_trace_report_t *rep);
int bb_tracer_analyze_events(bb_trace_report_t *rep, const bb_event_store_t *events);
void bb_tracer_call_path_at_seq(const bb_trace_report_t *rep, uint64_t seq_id, char *out, size_t cap);

#endif /* BB_TRACER_H */
