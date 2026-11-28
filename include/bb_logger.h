#ifndef BB_LOGGER_H
#define BB_LOGGER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    BB_EVT_RUN_START = 0,
    BB_EVT_RUN_END,
    BB_EVT_FUNCTION_ENTER,
    BB_EVT_FUNCTION_EXIT,
    BB_EVT_ALLOCATION,
    BB_EVT_DEALLOCATION,
    BB_EVT_REALLOCATION,
    BB_EVT_MEMORY_WARNING,
    BB_EVT_SANITIZER_DIAGNOSTIC,
    BB_EVT_PROCESS_SIGNAL,
    BB_EVT_LEAK_SUMMARY,
    BB_EVT_UNKNOWN
} bb_event_type_t;

typedef struct {
    uint64_t seq_id;
    uint64_t timestamp_ns;
    bb_event_type_t type;
    char func_name[128];
    uint64_t func_addr;
    uint64_t caller_addr;
    uint64_t alloc_id;
    uint64_t ptr_addr;
    uint64_t old_ptr_addr;
    uint64_t size;
    uint64_t old_size;
    char file[256];
    int line;
    int signal_num;
    int exit_code;
    uint64_t finding_id;
    char category[64];
    char message[512];
} bb_event_t;

typedef struct {
    bb_event_t *items;
    size_t count;
    size_t capacity;
    size_t parse_errors;
} bb_event_store_t;

void bb_event_store_init(bb_event_store_t *store);
void bb_event_store_free(bb_event_store_t *store);
int bb_event_store_push(bb_event_store_t *store, const bb_event_t *evt);
int bb_event_store_load_jsonl(bb_event_store_t *store, const char *path);
int bb_event_store_save_jsonl(const bb_event_store_t *store, const char *path);
int bb_event_store_append_jsonl(const char *path, const bb_event_t *evt);

const char *bb_event_type_to_str(bb_event_type_t type);
bb_event_type_t bb_str_to_event_type(const char *str);
int bb_event_format_json_line(const bb_event_t *evt, char *buf, size_t cap);
int bb_event_parse_json_line(const char *line, bb_event_t *out_evt);

#endif /* BB_LOGGER_H */
