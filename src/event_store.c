#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "bb_logger.h"
#include "bugbuster.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bb_event_store_init(bb_event_store_t *store) {
    if (!store) {
        return;
    }
    memset(store, 0, sizeof(*store));
}

void bb_event_store_free(bb_event_store_t *store) {
    if (!store) {
        return;
    }
    free(store->items);
    memset(store, 0, sizeof(*store));
}

int bb_event_store_push(bb_event_store_t *store, const bb_event_t *evt) {
    if (!store || !evt) {
        return -1;
    }
    if (store->count >= store->capacity) {
        size_t new_cap = store->capacity == 0 ? 128 : store->capacity * 2;
        if (new_cap < store->capacity) {
            return -1;
        }
        bb_event_t *new_items = (bb_event_t *)realloc(store->items, new_cap * sizeof(bb_event_t));
        if (!new_items) {
            return -1;
        }
        store->items = new_items;
        store->capacity = new_cap;
    }
    store->items[store->count++] = *evt;
    return 0;
}

const char *bb_event_type_to_str(bb_event_type_t type) {
    switch (type) {
        case BB_EVT_RUN_START:            return "RUN_START";
        case BB_EVT_RUN_END:              return "RUN_END";
        case BB_EVT_FUNCTION_ENTER:       return "FUNCTION_ENTER";
        case BB_EVT_FUNCTION_EXIT:        return "FUNCTION_EXIT";
        case BB_EVT_ALLOCATION:           return "ALLOCATION";
        case BB_EVT_DEALLOCATION:         return "DEALLOCATION";
        case BB_EVT_REALLOCATION:         return "REALLOCATION";
        case BB_EVT_MEMORY_WARNING:       return "MEMORY_WARNING";
        case BB_EVT_SANITIZER_DIAGNOSTIC: return "SANITIZER_DIAGNOSTIC";
        case BB_EVT_PROCESS_SIGNAL:       return "PROCESS_SIGNAL";
        case BB_EVT_LEAK_SUMMARY:         return "LEAK_SUMMARY";
        default:                          return "UNKNOWN";
    }
}

bb_event_type_t bb_str_to_event_type(const char *str) {
    if (!str) return BB_EVT_UNKNOWN;
    if (strcmp(str, "RUN_START") == 0) return BB_EVT_RUN_START;
    if (strcmp(str, "RUN_END") == 0) return BB_EVT_RUN_END;
    if (strcmp(str, "FUNCTION_ENTER") == 0) return BB_EVT_FUNCTION_ENTER;
    if (strcmp(str, "FUNCTION_EXIT") == 0) return BB_EVT_FUNCTION_EXIT;
    if (strcmp(str, "ALLOCATION") == 0) return BB_EVT_ALLOCATION;
    if (strcmp(str, "DEALLOCATION") == 0) return BB_EVT_DEALLOCATION;
    if (strcmp(str, "REALLOCATION") == 0) return BB_EVT_REALLOCATION;
    if (strcmp(str, "MEMORY_WARNING") == 0) return BB_EVT_MEMORY_WARNING;
    if (strcmp(str, "SANITIZER_DIAGNOSTIC") == 0) return BB_EVT_SANITIZER_DIAGNOSTIC;
    if (strcmp(str, "PROCESS_SIGNAL") == 0) return BB_EVT_PROCESS_SIGNAL;
    if (strcmp(str, "LEAK_SUMMARY") == 0) return BB_EVT_LEAK_SUMMARY;
    return BB_EVT_UNKNOWN;
}

int bb_event_format_json_line(const bb_event_t *evt, char *buf, size_t cap) {
    if (!evt || !buf || cap < 64) {
        return -1;
    }
    size_t pos = 0;
    int n = snprintf(buf, cap,
                     "{\"seq\":%llu,\"ts_ns\":%llu,\"type\":\"%s\"",
                     (unsigned long long)evt->seq_id,
                     (unsigned long long)evt->timestamp_ns,
                     bb_event_type_to_str(evt->type));
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    pos = (size_t)n;

    if (evt->func_name[0] != '\0') {
        n = snprintf(buf + pos, cap - pos, ",\"func\":");
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
        bb_json_append_escaped(buf, cap, &pos, evt->func_name);
    }
    if (evt->func_addr != 0) {
        n = snprintf(buf + pos, cap - pos, ",\"func_addr\":\"0x%llx\"", (unsigned long long)evt->func_addr);
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
    }
    if (evt->caller_addr != 0) {
        n = snprintf(buf + pos, cap - pos, ",\"caller_addr\":\"0x%llx\"", (unsigned long long)evt->caller_addr);
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
    }
    if (evt->alloc_id != 0) {
        n = snprintf(buf + pos, cap - pos, ",\"alloc_id\":%llu", (unsigned long long)evt->alloc_id);
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
    }
    if (evt->ptr_addr != 0) {
        n = snprintf(buf + pos, cap - pos, ",\"addr\":\"0x%llx\"", (unsigned long long)evt->ptr_addr);
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
    }
    if (evt->old_ptr_addr != 0) {
        n = snprintf(buf + pos, cap - pos, ",\"old_addr\":\"0x%llx\"", (unsigned long long)evt->old_ptr_addr);
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
    }
    if (evt->size != 0 || evt->type == BB_EVT_ALLOCATION || evt->type == BB_EVT_REALLOCATION || evt->type == BB_EVT_LEAK_SUMMARY) {
        n = snprintf(buf + pos, cap - pos, ",\"size\":%llu", (unsigned long long)evt->size);
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
    }
    if (evt->old_size != 0) {
        n = snprintf(buf + pos, cap - pos, ",\"old_size\":%llu", (unsigned long long)evt->old_size);
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
    }
    if (evt->file[0] != '\0') {
        n = snprintf(buf + pos, cap - pos, ",\"file\":");
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
        bb_json_append_escaped(buf, cap, &pos, evt->file);
    }
    if (evt->line > 0) {
        n = snprintf(buf + pos, cap - pos, ",\"line\":%d", evt->line);
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
    }
    if (evt->signal_num != 0) {
        n = snprintf(buf + pos, cap - pos, ",\"signal\":%d", evt->signal_num);
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
    }
    if (evt->type == BB_EVT_RUN_END) {
        n = snprintf(buf + pos, cap - pos, ",\"exit_code\":%d", evt->exit_code);
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
    }
    if (evt->finding_id != 0) {
        n = snprintf(buf + pos, cap - pos, ",\"finding_id\":%llu", (unsigned long long)evt->finding_id);
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
    }
    if (evt->category[0] != '\0') {
        n = snprintf(buf + pos, cap - pos, ",\"category\":");
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
        bb_json_append_escaped(buf, cap, &pos, evt->category);
    }
    if (evt->message[0] != '\0') {
        n = snprintf(buf + pos, cap - pos, ",\"msg\":");
        if (n < 0 || pos + (size_t)n >= cap) return -1;
        pos += (size_t)n;
        bb_json_append_escaped(buf, cap, &pos, evt->message);
    }
    if (pos + 2 >= cap) {
        return -1;
    }
    buf[pos++] = '}';
    buf[pos] = '\0';
    return 0;
}

static const char *skip_ws(const char *p) {
    while (*p && isspace((unsigned char)*p)) {
        p++;
    }
    return p;
}

static const char *parse_json_string(const char *p, char *out, size_t cap) {
    if (*p != '"') {
        return NULL;
    }
    p++;
    size_t idx = 0;
    while (*p && *p != '"') {
        unsigned char ch = (unsigned char)*p;
        if (ch == '\\') {
            p++;
            if (!*p) return NULL;
            switch (*p) {
                case '"':  ch = '"'; break;
                case '\\': ch = '\\'; break;
                case '/':  ch = '/'; break;
                case 'b':  ch = '\b'; break;
                case 'f':  ch = '\f'; break;
                case 'n':  ch = '\n'; break;
                case 'r':  ch = '\r'; break;
                case 't':  ch = '\t'; break;
                case 'u':
                    /* Skip 4 hex digits safely */
                    for (int i = 0; i < 4 && p[1]; i++) p++;
                    ch = '?';
                    break;
                default:
                    ch = (unsigned char)*p;
                    break;
            }
        }
        if (out && idx + 1 < cap) {
            out[idx++] = (char)ch;
        }
        p++;
    }
    if (*p != '"') {
        return NULL;
    }
    if (out && cap > 0) {
        out[idx] = '\0';
    }
    return p + 1;
}

static const char *skip_json_value(const char *p) {
    p = skip_ws(p);
    if (*p == '"') {
        return parse_json_string(p, NULL, 0);
    }
    if (*p == '{' || *p == '[') {
        char open_c = *p;
        char close_c = open_c == '{' ? '}' : ']';
        int depth = 1;
        p++;
        while (*p && depth > 0) {
            if (*p == '"') {
                p = parse_json_string(p, NULL, 0);
                if (!p) return NULL;
                continue;
            }
            if (*p == open_c) depth++;
            else if (*p == close_c) depth--;
            p++;
        }
        return depth == 0 ? p : NULL;
    }
    while (*p && *p != ',' && *p != '}' && !isspace((unsigned char)*p)) {
        p++;
    }
    return p;
}

static uint64_t parse_u64_or_hex(const char *s) {
    if (!s || !*s) return 0;
    return (uint64_t)strtoull(s, NULL, 0);
}

int bb_event_parse_json_line(const char *line, bb_event_t *out_evt) {
    if (!line || !out_evt) {
        return -1;
    }
    memset(out_evt, 0, sizeof(*out_evt));
    out_evt->type = BB_EVT_UNKNOWN;

    const char *p = skip_ws(line);
    if (*p != '{') {
        return -1;
    }
    p++;

    bool has_type = false;
    while (*p) {
        p = skip_ws(p);
        if (*p == '}') {
            return has_type ? 0 : -1;
        }
        if (*p == ',') {
            p++;
            continue;
        }
        char key[64];
        p = parse_json_string(p, key, sizeof(key));
        if (!p) return -1;
        p = skip_ws(p);
        if (*p != ':') return -1;
        p = skip_ws(p + 1);

        char val_str[512];
        if (*p == '"') {
            p = parse_json_string(p, val_str, sizeof(val_str));
            if (!p) return -1;

            if (strcmp(key, "type") == 0) {
                out_evt->type = bb_str_to_event_type(val_str);
                has_type = true;
            } else if (strcmp(key, "func") == 0) {
                bb_strlcpy(out_evt->func_name, val_str, sizeof(out_evt->func_name));
            } else if (strcmp(key, "func_addr") == 0) {
                out_evt->func_addr = parse_u64_or_hex(val_str);
            } else if (strcmp(key, "caller_addr") == 0) {
                out_evt->caller_addr = parse_u64_or_hex(val_str);
            } else if (strcmp(key, "addr") == 0) {
                out_evt->ptr_addr = parse_u64_or_hex(val_str);
            } else if (strcmp(key, "old_addr") == 0) {
                out_evt->old_ptr_addr = parse_u64_or_hex(val_str);
            } else if (strcmp(key, "file") == 0) {
                bb_strlcpy(out_evt->file, val_str, sizeof(out_evt->file));
            } else if (strcmp(key, "category") == 0) {
                bb_strlcpy(out_evt->category, val_str, sizeof(out_evt->category));
            } else if (strcmp(key, "msg") == 0) {
                bb_strlcpy(out_evt->message, val_str, sizeof(out_evt->message));
            }
        } else if (*p == '-' || isdigit((unsigned char)*p)) {
            char *endp = NULL;
            long long sval = strtoll(p, &endp, 10);
            if (endp == p) return -1;
            p = endp;

            if (strcmp(key, "seq") == 0) out_evt->seq_id = (uint64_t)sval;
            else if (strcmp(key, "ts_ns") == 0) out_evt->timestamp_ns = (uint64_t)sval;
            else if (strcmp(key, "alloc_id") == 0) out_evt->alloc_id = (uint64_t)sval;
            else if (strcmp(key, "size") == 0) out_evt->size = (uint64_t)sval;
            else if (strcmp(key, "old_size") == 0) out_evt->old_size = (uint64_t)sval;
            else if (strcmp(key, "line") == 0) out_evt->line = (int)sval;
            else if (strcmp(key, "signal") == 0) out_evt->signal_num = (int)sval;
            else if (strcmp(key, "exit_code") == 0) out_evt->exit_code = (int)sval;
            else if (strcmp(key, "finding_id") == 0) out_evt->finding_id = (uint64_t)sval;
        } else {
            p = skip_json_value(p);
            if (!p) return -1;
        }
    }
    return -1;
}

int bb_event_store_load_jsonl(bb_event_store_t *store, const char *path) {
    if (!store || !path) {
        return -1;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }
    char *line = NULL;
    size_t cap = 0;
    ssize_t nread;
    while ((nread = getline(&line, &cap, fp)) != -1) {
        while (nread > 0 && (line[nread - 1] == '\n' || line[nread - 1] == '\r')) {
            line[--nread] = '\0';
        }
        const char *trimmed = skip_ws(line);
        if (*trimmed == '\0') {
            continue;
        }
        bb_event_t evt;
        if (bb_event_parse_json_line(trimmed, &evt) == 0) {
            if (bb_event_store_push(store, &evt) != 0) {
                free(line);
                fclose(fp);
                return -1;
            }
        } else {
            store->parse_errors++;
        }
    }
    free(line);
    fclose(fp);
    return 0;
}

int bb_event_store_save_jsonl(const bb_event_store_t *store, const char *path) {
    if (!store || !path) {
        return -1;
    }
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return -1;
    }
    char buf[2048];
    for (size_t i = 0; i < store->count; i++) {
        if (bb_event_format_json_line(&store->items[i], buf, sizeof(buf)) == 0) {
            fprintf(fp, "%s\n", buf);
        }
    }
    if (fclose(fp) != 0) {
        return -1;
    }
    return 0;
}

int bb_event_store_append_jsonl(const char *path, const bb_event_t *evt) {
    if (!path || !evt) {
        return -1;
    }
    FILE *fp = fopen(path, "a");
    if (!fp) {
        return -1;
    }
    char buf[2048];
    int rc = bb_event_format_json_line(evt, buf, sizeof(buf));
    if (rc == 0) {
        fprintf(fp, "%s\n", buf);
    }
    if (fclose(fp) != 0) {
        return -1;
    }
    return rc;
}
