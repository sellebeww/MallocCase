#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "bb_tracer.h"
#include "bugbuster.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bb_trace_report_init(bb_trace_report_t *rep) {
    if (!rep) return;
    memset(rep, 0, sizeof(*rep));
}

void bb_trace_report_free(bb_trace_report_t *rep) {
    if (!rep) return;
    free(rep->nodes);
    free(rep->stats);
    memset(rep, 0, sizeof(*rep));
}

static int push_node(bb_trace_report_t *rep, const bb_call_node_t *node) {
    if (rep->node_count >= rep->node_cap) {
        size_t new_cap = rep->node_cap == 0 ? 64 : rep->node_cap * 2;
        bb_call_node_t *arr = (bb_call_node_t *)realloc(rep->nodes, new_cap * sizeof(bb_call_node_t));
        if (!arr) return -1;
        rep->nodes = arr;
        rep->node_cap = new_cap;
    }
    rep->nodes[rep->node_count++] = *node;
    return 0;
}

static bb_func_stat_t *get_or_add_stat(bb_trace_report_t *rep, const char *name, uint64_t addr) {
    for (size_t i = 0; i < rep->stat_count; i++) {
        if ((name[0] != '\0' && strcmp(rep->stats[i].func_name, name) == 0) ||
            (name[0] == '\0' && addr != 0 && rep->stats[i].func_addr == addr)) {
            return &rep->stats[i];
        }
    }
    if (rep->stat_count >= rep->stat_cap) {
        size_t new_cap = rep->stat_cap == 0 ? 32 : rep->stat_cap * 2;
        bb_func_stat_t *arr = (bb_func_stat_t *)realloc(rep->stats, new_cap * sizeof(bb_func_stat_t));
        if (!arr) return NULL;
        rep->stats = arr;
        rep->stat_cap = new_cap;
    }
    bb_func_stat_t *st = &rep->stats[rep->stat_count++];
    memset(st, 0, sizeof(*st));
    if (name[0] != '\0') {
        bb_strlcpy(st->func_name, name, sizeof(st->func_name));
    } else {
        snprintf(st->func_name, sizeof(st->func_name), "0x%llx", (unsigned long long)addr);
    }
    st->func_addr = addr;
    return st;
}

int bb_tracer_analyze_events(bb_trace_report_t *rep, const bb_event_store_t *events) {
    if (!rep || !events) return -1;

    int32_t *stack = NULL;
    size_t stack_len = 0;
    size_t stack_cap = 0;

    for (size_t i = 0; i < events->count; i++) {
        const bb_event_t *e = &events->items[i];
        if (e->type == BB_EVT_MEMORY_WARNING && strcmp(e->category, "trace_limit") == 0) {
            rep->truncated_events = true;
            continue;
        }
        if (e->type == BB_EVT_FUNCTION_ENTER) {
            if (stack_len >= stack_cap) {
                size_t nc = stack_cap == 0 ? 64 : stack_cap * 2;
                int32_t *ns = (int32_t *)realloc(stack, nc * sizeof(int32_t));
                if (!ns) {
                    free(stack);
                    return -1;
                }
                stack = ns;
                stack_cap = nc;
            }
            bb_call_node_t node;
            memset(&node, 0, sizeof(node));
            node.node_id = (int32_t)rep->node_count;
            node.parent_id = stack_len > 0 ? stack[stack_len - 1] : -1;
            node.depth = (uint32_t)stack_len;
            if (e->func_name[0] != '\0') {
                bb_strlcpy(node.func_name, e->func_name, sizeof(node.func_name));
            } else {
                snprintf(node.func_name, sizeof(node.func_name), "0x%llx", (unsigned long long)e->func_addr);
            }
            node.func_addr = e->func_addr;
            node.enter_seq = e->seq_id;
            node.enter_ts_ns = e->timestamp_ns;
            node.closed = false;

            if (push_node(rep, &node) != 0) {
                free(stack);
                return -1;
            }
            stack[stack_len++] = node.node_id;
            if ((uint32_t)stack_len > rep->max_depth) {
                rep->max_depth = (uint32_t)stack_len;
            }

            bb_func_stat_t *st = get_or_add_stat(rep, node.func_name, e->func_addr);
            if (st) {
                st->call_count++;
            }
        } else if (e->type == BB_EVT_FUNCTION_EXIT) {
            if (stack_len == 0) {
                continue;
            }
            /* Match top of stack or unwind if mismatched */
            size_t match_idx = stack_len;
            for (size_t k = stack_len; k > 0; k--) {
                int32_t nid = stack[k - 1];
                bb_call_node_t *cand = &rep->nodes[nid];
                if ((e->func_addr != 0 && cand->func_addr == e->func_addr) ||
                    (e->func_name[0] != '\0' && strcmp(cand->func_name, e->func_name) == 0)) {
                    match_idx = k - 1;
                    break;
                }
            }
            if (match_idx == stack_len) {
                match_idx = stack_len - 1;
            }
            while (stack_len > match_idx) {
                int32_t nid = stack[--stack_len];
                bb_call_node_t *n = &rep->nodes[nid];
                n->exit_seq = e->seq_id;
                n->exit_ts_ns = e->timestamp_ns;
                n->duration_ns = (e->timestamp_ns >= n->enter_ts_ns) ? (e->timestamp_ns - n->enter_ts_ns) : 0;
                n->closed = true;

                bb_func_stat_t *st = get_or_add_stat(rep, n->func_name, n->func_addr);
                if (st) {
                    st->total_duration_ns += n->duration_ns;
                    if (st->call_count == 1 || n->duration_ns < st->min_duration_ns) {
                        st->min_duration_ns = n->duration_ns;
                    }
                    if (n->duration_ns > st->max_duration_ns) {
                        st->max_duration_ns = n->duration_ns;
                    }
                }
            }
        } else if (e->type == BB_EVT_ALLOCATION) {
            if (stack_len > 0) {
                int32_t top_id = stack[stack_len - 1];
                rep->nodes[top_id].alloc_count++;
                bb_func_stat_t *st = get_or_add_stat(rep, rep->nodes[top_id].func_name, rep->nodes[top_id].func_addr);
                if (st) st->alloc_count++;
            } else if (e->func_name[0] != '\0') {
                bb_func_stat_t *st = get_or_add_stat(rep, e->func_name, 0);
                if (st) st->alloc_count++;
            }
        }
    }

    rep->unclosed_frames = (uint32_t)stack_len;
    free(stack);
    return 0;
}

void bb_tracer_call_path_at_seq(const bb_trace_report_t *rep, uint64_t seq_id, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!rep || rep->node_count == 0) return;

    size_t pos = 0;
    bool first = true;
    for (size_t i = 0; i < rep->node_count; i++) {
        const bb_call_node_t *n = &rep->nodes[i];
        if (n->enter_seq <= seq_id && (!n->closed || n->exit_seq >= seq_id)) {
            int written = snprintf(out + pos, cap - pos, "%s%s()",
                                   first ? "" : " -> ", n->func_name);
            if (written <= 0 || pos + (size_t)written >= cap) {
                break;
            }
            pos += (size_t)written;
            first = false;
        }
    }
}
