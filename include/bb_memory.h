#ifndef BB_MEMORY_H
#define BB_MEMORY_H

#include "bb_logger.h"
#include "bb_tracer.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    BB_ALLOC_ACTIVE = 0,
    BB_ALLOC_FREED = 1,
    BB_ALLOC_REALLOCATED = 2,
    BB_ALLOC_LEAK_SUSPECT = 3
} bb_alloc_status_t;

typedef struct {
    uint64_t alloc_id;
    uint64_t address;
    uint64_t size;
    uint64_t initial_size;
    char file[256];
    int line;
    char func[128];
    uint64_t alloc_ts_ns;
    uint64_t free_ts_ns;
    uint64_t lifetime_ns;
    bb_alloc_status_t status;
    uint32_t realloc_count;
    char freed_file[256];
    int freed_line;
    char freed_func[128];
    uint64_t alloc_event_seq;
    uint64_t free_event_seq;
    char call_path[512];
} bb_alloc_record_t;

typedef struct {
    uint64_t event_seq;
    uint64_t timestamp_ns;
    char kind[64];
    uint64_t address;
    uint64_t related_alloc_id;
    char file[256];
    int line;
    char func[128];
    char detail[512];
} bb_mem_warning_t;

typedef struct {
    uint64_t total_allocated_bytes;
    uint64_t total_freed_bytes;
    uint64_t current_allocated_bytes;
    uint64_t peak_allocated_bytes;
    uint64_t total_alloc_count;
    uint64_t active_alloc_count;
    uint64_t completed_alloc_count;
    uint64_t realloc_count;
    uint64_t warning_count;
    uint64_t leak_candidate_count;
    uint64_t leak_candidate_bytes;
    uint64_t min_lifetime_ns;
    uint64_t max_lifetime_ns;
    uint64_t avg_lifetime_ns;
    uint64_t completed_with_lifetime_count;
} bb_heap_stats_t;

typedef struct {
    bb_alloc_record_t *records;
    size_t record_count;
    size_t record_cap;
    bb_mem_warning_t *warnings;
    size_t warning_count;
    size_t warning_cap;
    bb_heap_stats_t stats;
} bb_memory_report_t;

void bb_memory_report_init(bb_memory_report_t *rep);
void bb_memory_report_free(bb_memory_report_t *rep);
int bb_memory_analyze_events(bb_memory_report_t *rep,
                             const bb_event_store_t *events,
                             const bb_trace_report_t *trace,
                             bool process_exited);
const bb_alloc_record_t *bb_memory_find_by_id(const bb_memory_report_t *rep, uint64_t alloc_id);
const bb_alloc_record_t *bb_memory_find_by_addr(const bb_memory_report_t *rep, uint64_t addr);
const char *bb_alloc_status_to_str(bb_alloc_status_t st);

#endif /* BB_MEMORY_H */
