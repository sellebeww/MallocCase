#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "bb_memory.h"
#include "bugbuster.h"

#include <stdlib.h>
#include <string.h>

void bb_memory_report_init(bb_memory_report_t *rep) {
    if (!rep) return;
    memset(rep, 0, sizeof(*rep));
}

void bb_memory_report_free(bb_memory_report_t *rep) {
    if (!rep) return;
    free(rep->records);
    free(rep->warnings);
    memset(rep, 0, sizeof(*rep));
}

static int push_record(bb_memory_report_t *rep, const bb_alloc_record_t *rec) {
    if (rep->record_count >= rep->record_cap) {
        size_t new_cap = rep->record_cap == 0 ? 64 : rep->record_cap * 2;
        bb_alloc_record_t *arr = (bb_alloc_record_t *)realloc(rep->records, new_cap * sizeof(bb_alloc_record_t));
        if (!arr) return -1;
        rep->records = arr;
        rep->record_cap = new_cap;
    }
    rep->records[rep->record_count++] = *rec;
    return 0;
}

static int push_warning(bb_memory_report_t *rep, const bb_mem_warning_t *w) {
    if (rep->warning_count >= rep->warning_cap) {
        size_t new_cap = rep->warning_cap == 0 ? 16 : rep->warning_cap * 2;
        bb_mem_warning_t *arr = (bb_mem_warning_t *)realloc(rep->warnings, new_cap * sizeof(bb_mem_warning_t));
        if (!arr) return -1;
        rep->warnings = arr;
        rep->warning_cap = new_cap;
    }
    rep->warnings[rep->warning_count++] = *w;
    return 0;
}

static bb_alloc_record_t *find_mutable_record(bb_memory_report_t *rep, uint64_t alloc_id, uint64_t addr, bool active_only) {
    if (alloc_id != 0) {
        for (size_t i = rep->record_count; i > 0; i--) {
            bb_alloc_record_t *r = &rep->records[i - 1];
            if (r->alloc_id == alloc_id && (!active_only || r->status == BB_ALLOC_ACTIVE)) {
                return r;
            }
        }
    }
    if (addr != 0) {
        for (size_t i = rep->record_count; i > 0; i--) {
            bb_alloc_record_t *r = &rep->records[i - 1];
            if (r->address == addr && (!active_only || r->status == BB_ALLOC_ACTIVE)) {
                return r;
            }
        }
    }
    return NULL;
}

const bb_alloc_record_t *bb_memory_find_by_id(const bb_memory_report_t *rep, uint64_t alloc_id) {
    if (!rep || alloc_id == 0) return NULL;
    for (size_t i = 0; i < rep->record_count; i++) {
        if (rep->records[i].alloc_id == alloc_id) {
            return &rep->records[i];
        }
    }
    return NULL;
}

const bb_alloc_record_t *bb_memory_find_by_addr(const bb_memory_report_t *rep, uint64_t addr) {
    if (!rep || addr == 0) return NULL;
    /* Prefer exact match first, then range containment from most recent to oldest */
    for (size_t i = rep->record_count; i > 0; i--) {
        if (rep->records[i - 1].address == addr) {
            return &rep->records[i - 1];
        }
    }
    for (size_t i = rep->record_count; i > 0; i--) {
        const bb_alloc_record_t *r = &rep->records[i - 1];
        if (r->address != 0 && r->size > 0 &&
            addr >= r->address && addr < r->address + r->size) {
            return r;
        }
    }
    return NULL;
}

const char *bb_alloc_status_to_str(bb_alloc_status_t st) {
    switch (st) {
        case BB_ALLOC_ACTIVE:       return "ACTIVE";
        case BB_ALLOC_FREED:        return "FREED";
        case BB_ALLOC_REALLOCATED:  return "REALLOCATED";
        case BB_ALLOC_LEAK_SUSPECT: return "LEAK_SUSPECT";
        default:                    return "UNKNOWN";
    }
}

int bb_memory_analyze_events(bb_memory_report_t *rep,
                             const bb_event_store_t *events,
                             const bb_trace_report_t *trace,
                             bool process_exited) {
    if (!rep || !events) return -1;

    uint64_t lifetime_sum = 0;
    bool has_lifetime = false;

    for (size_t i = 0; i < events->count; i++) {
        const bb_event_t *e = &events->items[i];
        if (e->type == BB_EVT_ALLOCATION) {
            bb_alloc_record_t r;
            memset(&r, 0, sizeof(r));
            r.alloc_id = e->alloc_id != 0 ? e->alloc_id : (rep->stats.total_alloc_count + 1);
            r.address = e->ptr_addr;
            r.size = e->size;
            r.initial_size = e->size;
            bb_strlcpy(r.file, e->file, sizeof(r.file));
            r.line = e->line;
            bb_strlcpy(r.func, e->func_name, sizeof(r.func));
            r.alloc_ts_ns = e->timestamp_ns;
            r.status = BB_ALLOC_ACTIVE;
            r.alloc_event_seq = e->seq_id;
            if (trace) {
                bb_tracer_call_path_at_seq(trace, e->seq_id, r.call_path, sizeof(r.call_path));
            }
            if (push_record(rep, &r) != 0) return -1;

            rep->stats.total_alloc_count++;
            rep->stats.active_alloc_count++;
            rep->stats.total_allocated_bytes += e->size;
            rep->stats.current_allocated_bytes += e->size;
            if (rep->stats.current_allocated_bytes > rep->stats.peak_allocated_bytes) {
                rep->stats.peak_allocated_bytes = rep->stats.current_allocated_bytes;
            }
        } else if (e->type == BB_EVT_REALLOCATION) {
            rep->stats.realloc_count++;
            bb_alloc_record_t *r = find_mutable_record(rep, e->alloc_id, e->old_ptr_addr, true);
            if (r) {
                uint64_t prev_sz = r->size;
                r->address = e->ptr_addr;
                r->size = e->size;
                r->realloc_count++;
                rep->stats.total_allocated_bytes += e->size;
                rep->stats.total_freed_bytes += prev_sz;
                if (rep->stats.current_allocated_bytes >= prev_sz) {
                    rep->stats.current_allocated_bytes -= prev_sz;
                } else {
                    rep->stats.current_allocated_bytes = 0;
                }
                rep->stats.current_allocated_bytes += e->size;
                if (rep->stats.current_allocated_bytes > rep->stats.peak_allocated_bytes) {
                    rep->stats.peak_allocated_bytes = rep->stats.current_allocated_bytes;
                }
            } else {
                bb_alloc_record_t nr;
                memset(&nr, 0, sizeof(nr));
                nr.alloc_id = e->alloc_id != 0 ? e->alloc_id : (rep->stats.total_alloc_count + 1);
                nr.address = e->ptr_addr;
                nr.size = e->size;
                nr.initial_size = e->size;
                bb_strlcpy(nr.file, e->file, sizeof(nr.file));
                nr.line = e->line;
                bb_strlcpy(nr.func, e->func_name, sizeof(nr.func));
                nr.alloc_ts_ns = e->timestamp_ns;
                nr.status = BB_ALLOC_ACTIVE;
                nr.realloc_count = 1;
                nr.alloc_event_seq = e->seq_id;
                if (trace) {
                    bb_tracer_call_path_at_seq(trace, e->seq_id, nr.call_path, sizeof(nr.call_path));
                }
                if (push_record(rep, &nr) != 0) return -1;
                rep->stats.total_alloc_count++;
                rep->stats.active_alloc_count++;
                rep->stats.total_allocated_bytes += e->size;
                rep->stats.current_allocated_bytes += e->size;
                if (rep->stats.current_allocated_bytes > rep->stats.peak_allocated_bytes) {
                    rep->stats.peak_allocated_bytes = rep->stats.current_allocated_bytes;
                }
            }
        } else if (e->type == BB_EVT_DEALLOCATION) {
            bb_alloc_record_t *r = find_mutable_record(rep, e->alloc_id, e->ptr_addr, true);
            if (r) {
                r->status = BB_ALLOC_FREED;
                r->free_ts_ns = e->timestamp_ns;
                r->lifetime_ns = (e->timestamp_ns >= r->alloc_ts_ns) ? (e->timestamp_ns - r->alloc_ts_ns) : 0;
                bb_strlcpy(r->freed_file, e->file, sizeof(r->freed_file));
                r->freed_line = e->line;
                bb_strlcpy(r->freed_func, e->func_name, sizeof(r->freed_func));
                r->free_event_seq = e->seq_id;

                rep->stats.total_freed_bytes += r->size;
                if (rep->stats.current_allocated_bytes >= r->size) {
                    rep->stats.current_allocated_bytes -= r->size;
                } else {
                    rep->stats.current_allocated_bytes = 0;
                }
                if (rep->stats.active_alloc_count > 0) {
                    rep->stats.active_alloc_count--;
                }
                rep->stats.completed_alloc_count++;
                rep->stats.completed_with_lifetime_count++;
                lifetime_sum += r->lifetime_ns;
                if (!has_lifetime || r->lifetime_ns < rep->stats.min_lifetime_ns) {
                    rep->stats.min_lifetime_ns = r->lifetime_ns;
                }
                if (!has_lifetime || r->lifetime_ns > rep->stats.max_lifetime_ns) {
                    rep->stats.max_lifetime_ns = r->lifetime_ns;
                }
                has_lifetime = true;
            }
        } else if (e->type == BB_EVT_MEMORY_WARNING) {
            bb_mem_warning_t w;
            memset(&w, 0, sizeof(w));
            w.event_seq = e->seq_id;
            w.timestamp_ns = e->timestamp_ns;
            bb_strlcpy(w.kind, e->category, sizeof(w.kind));
            w.address = e->ptr_addr;
            w.related_alloc_id = e->alloc_id;
            bb_strlcpy(w.file, e->file, sizeof(w.file));
            w.line = e->line;
            bb_strlcpy(w.func, e->func_name, sizeof(w.func));
            bb_strlcpy(w.detail, e->message, sizeof(w.detail));
            if (push_warning(rep, &w) != 0) return -1;
            rep->stats.warning_count++;
        }
    }

    if (rep->stats.completed_with_lifetime_count > 0) {
        rep->stats.avg_lifetime_ns = lifetime_sum / rep->stats.completed_with_lifetime_count;
    }

    if (process_exited) {
        for (size_t i = 0; i < rep->record_count; i++) {
            if (rep->records[i].status == BB_ALLOC_ACTIVE) {
                rep->records[i].status = BB_ALLOC_LEAK_SUSPECT;
                rep->stats.leak_candidate_count++;
                rep->stats.leak_candidate_bytes += rep->records[i].size;
            }
        }
    }

    return 0;
}
