#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "bb_runtime.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__GNUC__) || defined(__clang__)
#define RT_NOINSTR __attribute__((no_instrument_function))
#else
#define RT_NOINSTR
#endif

#define RT_BUF_CAP 16384
#define RT_SYM_CACHE_SIZE 512

typedef struct {
    uint64_t alloc_id;
    uintptr_t addr;
    size_t size;
    char file[160];
    int line;
    char func[96];
    uint64_t alloc_ts_ns;
    int active;
    char freed_file[160];
    int freed_line;
    char freed_func[96];
} rt_alloc_t;

typedef struct {
    uintptr_t addr;
    char name[128];
    int valid;
} rt_sym_cache_t;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local int g_in_hook = 0;

static int g_initialized = 0;
static int g_finalized = 0;
static int g_log_fd = -1;
static int g_log_disabled = 0;
static uint64_t g_start_ns = 0;
static uint64_t g_seq = 0;
static uint64_t g_next_alloc_id = 0;
static uint64_t g_func_event_count = 0;
static uint64_t g_max_func_events = 100000;
static int g_trace_limit_warned = 0;

static char g_write_buf[RT_BUF_CAP];
static size_t g_write_pos = 0;

static rt_alloc_t *g_allocs = NULL;
static size_t g_alloc_count = 0;
static size_t g_alloc_cap = 0;

static rt_sym_cache_t g_sym_cache[RT_SYM_CACHE_SIZE];

RT_NOINSTR static uint64_t rt_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

RT_NOINSTR static uint64_t rt_rel_ns(void) {
    uint64_t now = rt_now_ns();
    return now >= g_start_ns ? (now - g_start_ns) : 0;
}

RT_NOINSTR static void rt_strlcpy(char *dst, const char *src, size_t cap) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= cap) len = cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

RT_NOINSTR static void rt_flush_locked(void) {
    if (g_log_fd < 0 || g_write_pos == 0) {
        g_write_pos = 0;
        return;
    }
    size_t off = 0;
    while (off < g_write_pos) {
        ssize_t n = write(g_log_fd, g_write_buf + off, g_write_pos - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        off += (size_t)n;
    }
    g_write_pos = 0;
}

RT_NOINSTR static void rt_write_raw_locked(const char *data, size_t len) {
    if (g_log_fd < 0 || !data || len == 0) return;
    if (len >= RT_BUF_CAP) {
        rt_flush_locked();
        size_t off = 0;
        while (off < len) {
            ssize_t n = write(g_log_fd, data + off, len - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            off += (size_t)n;
        }
        return;
    }
    if (g_write_pos + len > RT_BUF_CAP) {
        rt_flush_locked();
    }
    memcpy(g_write_buf + g_write_pos, data, len);
    g_write_pos += len;
}

RT_NOINSTR static void rt_append_json_str(char *dst, size_t cap, size_t *pos, const char *s) {
    if (!dst || !pos || *pos + 2 >= cap) return;
    dst[(*pos)++] = '"';
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p && *pos + 4 < cap; p++) {
            unsigned char c = *p;
            if (c == '"' || c == '\\') {
                dst[(*pos)++] = '\\';
                dst[(*pos)++] = (char)c;
            } else if (c == '\n') {
                dst[(*pos)++] = '\\';
                dst[(*pos)++] = 'n';
            } else if (c == '\r') {
                dst[(*pos)++] = '\\';
                dst[(*pos)++] = 'r';
            } else if (c == '\t') {
                dst[(*pos)++] = '\\';
                dst[(*pos)++] = 't';
            } else if (c >= 0x20) {
                dst[(*pos)++] = (char)c;
            }
        }
    }
    if (*pos + 1 < cap) {
        dst[(*pos)++] = '"';
    }
    dst[*pos] = '\0';
}

RT_NOINSTR static void rt_emit_event_locked(const char *type,
                                            const char *func,
                                            uintptr_t func_addr,
                                            uintptr_t caller_addr,
                                            uint64_t alloc_id,
                                            uintptr_t addr,
                                            uintptr_t old_addr,
                                            size_t size,
                                            size_t old_size,
                                            const char *file,
                                            int line,
                                            int exit_code,
                                            int has_exit,
                                            const char *category,
                                            const char *msg,
                                            int flush_now) {
    if (g_log_fd < 0) return;

    char line_buf[2048];
    uint64_t seq = ++g_seq;
    uint64_t ts = rt_rel_ns();
    int n = snprintf(line_buf, sizeof(line_buf),
                     "{\"seq\":%llu,\"ts_ns\":%llu,\"type\":\"%s\"",
                     (unsigned long long)seq,
                     (unsigned long long)ts,
                     type);
    if (n <= 0 || (size_t)n >= sizeof(line_buf)) return;
    size_t pos = (size_t)n;

    if (func && func[0] != '\0') {
        n = snprintf(line_buf + pos, sizeof(line_buf) - pos, ",\"func\":");
        if (n > 0 && pos + (size_t)n < sizeof(line_buf)) {
            pos += (size_t)n;
            rt_append_json_str(line_buf, sizeof(line_buf), &pos, func);
        }
    }
    if (func_addr != 0) {
        n = snprintf(line_buf + pos, sizeof(line_buf) - pos, ",\"func_addr\":\"0x%llx\"",
                     (unsigned long long)func_addr);
        if (n > 0 && pos + (size_t)n < sizeof(line_buf)) pos += (size_t)n;
    }
    if (caller_addr != 0) {
        n = snprintf(line_buf + pos, sizeof(line_buf) - pos, ",\"caller_addr\":\"0x%llx\"",
                     (unsigned long long)caller_addr);
        if (n > 0 && pos + (size_t)n < sizeof(line_buf)) pos += (size_t)n;
    }
    if (alloc_id != 0) {
        n = snprintf(line_buf + pos, sizeof(line_buf) - pos, ",\"alloc_id\":%llu",
                     (unsigned long long)alloc_id);
        if (n > 0 && pos + (size_t)n < sizeof(line_buf)) pos += (size_t)n;
    }
    if (addr != 0) {
        n = snprintf(line_buf + pos, sizeof(line_buf) - pos, ",\"addr\":\"0x%llx\"",
                     (unsigned long long)addr);
        if (n > 0 && pos + (size_t)n < sizeof(line_buf)) pos += (size_t)n;
    }
    if (old_addr != 0) {
        n = snprintf(line_buf + pos, sizeof(line_buf) - pos, ",\"old_addr\":\"0x%llx\"",
                     (unsigned long long)old_addr);
        if (n > 0 && pos + (size_t)n < sizeof(line_buf)) pos += (size_t)n;
    }
    if (size != 0 || strcmp(type, "ALLOCATION") == 0 || strcmp(type, "REALLOCATION") == 0 || strcmp(type, "LEAK_SUMMARY") == 0) {
        n = snprintf(line_buf + pos, sizeof(line_buf) - pos, ",\"size\":%zu", size);
        if (n > 0 && pos + (size_t)n < sizeof(line_buf)) pos += (size_t)n;
    }
    if (old_size != 0) {
        n = snprintf(line_buf + pos, sizeof(line_buf) - pos, ",\"old_size\":%zu", old_size);
        if (n > 0 && pos + (size_t)n < sizeof(line_buf)) pos += (size_t)n;
    }
    if (file && file[0] != '\0') {
        n = snprintf(line_buf + pos, sizeof(line_buf) - pos, ",\"file\":");
        if (n > 0 && pos + (size_t)n < sizeof(line_buf)) {
            pos += (size_t)n;
            rt_append_json_str(line_buf, sizeof(line_buf), &pos, file);
        }
    }
    if (line > 0) {
        n = snprintf(line_buf + pos, sizeof(line_buf) - pos, ",\"line\":%d", line);
        if (n > 0 && pos + (size_t)n < sizeof(line_buf)) pos += (size_t)n;
    }
    if (has_exit) {
        n = snprintf(line_buf + pos, sizeof(line_buf) - pos, ",\"exit_code\":%d", exit_code);
        if (n > 0 && pos + (size_t)n < sizeof(line_buf)) pos += (size_t)n;
    }
    if (category && category[0] != '\0') {
        n = snprintf(line_buf + pos, sizeof(line_buf) - pos, ",\"category\":");
        if (n > 0 && pos + (size_t)n < sizeof(line_buf)) {
            pos += (size_t)n;
            rt_append_json_str(line_buf, sizeof(line_buf), &pos, category);
        }
    }
    if (msg && msg[0] != '\0') {
        n = snprintf(line_buf + pos, sizeof(line_buf) - pos, ",\"msg\":");
        if (n > 0 && pos + (size_t)n < sizeof(line_buf)) {
            pos += (size_t)n;
            rt_append_json_str(line_buf, sizeof(line_buf), &pos, msg);
        }
    }
    if (pos + 2 < sizeof(line_buf)) {
        line_buf[pos++] = '}';
        line_buf[pos++] = '\n';
        rt_write_raw_locked(line_buf, pos);
    }
    if (flush_now) {
        rt_flush_locked();
    }
}

RT_NOINSTR static void rt_write_async_signal_str(int fd, const char *s) {
    if (fd < 0 || !s) return;
    size_t len = 0;
    while (s[len]) len++;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, s + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        off += (size_t)n;
    }
}

RT_NOINSTR static void rt_write_async_signal_u64(int fd, uint64_t val) {
    char buf[32];
    int i = 31;
    buf[i] = '\0';
    if (val == 0) {
        rt_write_async_signal_str(fd, "0");
        return;
    }
    while (val > 0 && i > 0) {
        buf[--i] = (char)('0' + (val % 10));
        val /= 10;
    }
    rt_write_async_signal_str(fd, &buf[i]);
}

RT_NOINSTR static void rt_signal_handler(int sig) {
    if (g_log_fd >= 0) {
        if (g_write_pos > 0) {
            size_t off = 0;
            while (off < g_write_pos) {
                ssize_t n = write(g_log_fd, g_write_buf + off, g_write_pos - off);
                if (n <= 0) break;
                off += (size_t)n;
            }
            g_write_pos = 0;
        }
        rt_write_async_signal_str(g_log_fd, "{\"seq\":");
        rt_write_async_signal_u64(g_log_fd, g_seq + 1);
        rt_write_async_signal_str(g_log_fd, ",\"ts_ns\":");
        rt_write_async_signal_u64(g_log_fd, rt_rel_ns());
        rt_write_async_signal_str(g_log_fd, ",\"type\":\"PROCESS_SIGNAL\",\"signal\":");
        rt_write_async_signal_u64(g_log_fd, (uint64_t)(sig >= 0 ? sig : 0));
        rt_write_async_signal_str(g_log_fd, ",\"msg\":\"Process terminated by fatal signal\"}\n");
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

RT_NOINSTR static void rt_ensure_init_locked(void) {
    if (g_initialized) return;
    g_initialized = 1;
    g_start_ns = rt_now_ns();

    const char *max_ev = getenv("BB_MAX_FUNC_EVENTS");
    if (max_ev && max_ev[0] != '\0') {
        unsigned long long parsed = strtoull(max_ev, NULL, 10);
        if (parsed > 0) {
            g_max_func_events = (uint64_t)parsed;
        }
    }

    const char *log_path = getenv("BB_EVENT_LOG");
    if (!log_path || log_path[0] == '\0') {
        log_path = "bugbuster_events.jsonl";
    }
    if (strcmp(log_path, "NONE") == 0) {
        g_log_disabled = 1;
        return;
    }

    g_log_fd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (g_log_fd < 0) {
        g_log_disabled = 1;
        fprintf(stderr, "[BUGBUSTER runtime] Warning: cannot open event log '%s': %s\n",
                log_path, strerror(errno));
        return;
    }

    const char *install_sig = getenv("BB_INSTALL_SIGNALS");
    if (install_sig && strcmp(install_sig, "1") == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = rt_signal_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESETHAND;
        sigaction(SIGSEGV, &sa, NULL);
        sigaction(SIGABRT, &sa, NULL);
        sigaction(SIGBUS, &sa, NULL);
        sigaction(SIGFPE, &sa, NULL);
        sigaction(SIGILL, &sa, NULL);
    }

    rt_emit_event_locked("RUN_START", NULL, 0, 0, 0, 0, 0, 0, 0,
                         NULL, 0, 0, 0, "runtime", "BUGBUSTER runtime initialized", 1);
}

RT_NOINSTR __attribute__((constructor))
static void bb_rt_ctor(void) {
    if (g_in_hook) return;
    g_in_hook = 1;
    pthread_mutex_lock(&g_lock);
    rt_ensure_init_locked();
    pthread_mutex_unlock(&g_lock);
    g_in_hook = 0;
}

RT_NOINSTR __attribute__((destructor))
static void bb_rt_dtor(void) {
    if (g_in_hook) return;
    g_in_hook = 1;
    pthread_mutex_lock(&g_lock);
    if (!g_finalized && g_initialized) {
        g_finalized = 1;
        size_t active_cnt = 0;
        size_t active_bytes = 0;
        for (size_t i = 0; i < g_alloc_count; i++) {
            if (g_allocs[i].active) {
                active_cnt++;
                active_bytes += g_allocs[i].size;
            }
        }
        char summary_msg[256];
        snprintf(summary_msg, sizeof(summary_msg),
                 "Tracked active allocations at exit: %zu (%zu bytes)",
                 active_cnt, active_bytes);
        rt_emit_event_locked("LEAK_SUMMARY", NULL, 0, 0, 0, 0, 0, active_bytes, 0,
                             NULL, 0, (int)active_cnt, 0,
                             active_cnt > 0 ? "leak_suspect" : "clean",
                             summary_msg, 0);
        rt_emit_event_locked("RUN_END", NULL, 0, 0, 0, 0, 0, 0, 0,
                             NULL, 0, 0, 1, "runtime", "Process shutdown", 1);
        if (g_log_fd >= 0) {
            close(g_log_fd);
            g_log_fd = -1;
        }
        free(g_allocs);
        g_allocs = NULL;
        g_alloc_count = 0;
        g_alloc_cap = 0;
    }
    pthread_mutex_unlock(&g_lock);
    g_in_hook = 0;
}

RT_NOINSTR static void rt_resolve_symbol_locked(void *addr, char *out, size_t cap) {
    uintptr_t uaddr = (uintptr_t)addr;
    size_t slot = (size_t)((uaddr >> 2) % RT_SYM_CACHE_SIZE);
    if (g_sym_cache[slot].valid && g_sym_cache[slot].addr == uaddr) {
        rt_strlcpy(out, g_sym_cache[slot].name, cap);
        return;
    }

    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr(addr, &info) != 0 && info.dli_sname && info.dli_sname[0] != '\0') {
        rt_strlcpy(g_sym_cache[slot].name, info.dli_sname, sizeof(g_sym_cache[slot].name));
    } else {
        snprintf(g_sym_cache[slot].name, sizeof(g_sym_cache[slot].name),
                 "0x%llx", (unsigned long long)uaddr);
    }
    g_sym_cache[slot].addr = uaddr;
    g_sym_cache[slot].valid = 1;
    rt_strlcpy(out, g_sym_cache[slot].name, cap);
}

RT_NOINSTR void __cyg_profile_func_enter(void *this_fn, void *call_site) {
    if (g_in_hook || g_finalized) return;
    g_in_hook = 1;
    pthread_mutex_lock(&g_lock);
    rt_ensure_init_locked();
    if (!g_log_disabled && g_log_fd >= 0) {
        if (g_func_event_count < g_max_func_events) {
            char name[128];
            rt_resolve_symbol_locked(this_fn, name, sizeof(name));
            rt_emit_event_locked("FUNCTION_ENTER", name,
                                 (uintptr_t)this_fn, (uintptr_t)call_site,
                                 0, 0, 0, 0, 0, NULL, 0, 0, 0, NULL, NULL, 0);
            g_func_event_count++;
        } else if (!g_trace_limit_warned) {
            g_trace_limit_warned = 1;
            rt_emit_event_locked("MEMORY_WARNING", NULL, 0, 0, 0, 0, 0, 0, 0,
                                 NULL, 0, 0, 0, "trace_limit",
                                 "Function event limit reached; further FUNCTION_ENTER/EXIT omitted", 1);
        }
    }
    pthread_mutex_unlock(&g_lock);
    g_in_hook = 0;
}

RT_NOINSTR void __cyg_profile_func_exit(void *this_fn, void *call_site) {
    if (g_in_hook || g_finalized) return;
    g_in_hook = 1;
    pthread_mutex_lock(&g_lock);
    if (g_initialized && !g_log_disabled && g_log_fd >= 0) {
        if (g_func_event_count < g_max_func_events) {
            char name[128];
            rt_resolve_symbol_locked(this_fn, name, sizeof(name));
            rt_emit_event_locked("FUNCTION_EXIT", name,
                                 (uintptr_t)this_fn, (uintptr_t)call_site,
                                 0, 0, 0, 0, 0, NULL, 0, 0, 0, NULL, NULL, 0);
            g_func_event_count++;
        }
    }
    pthread_mutex_unlock(&g_lock);
    g_in_hook = 0;
}

RT_NOINSTR static rt_alloc_t *rt_record_alloc_locked(void *ptr, size_t size,
                                                   const char *file, int line, const char *func) {
    if (g_alloc_count >= g_alloc_cap) {
        size_t new_cap = g_alloc_cap == 0 ? 128 : g_alloc_cap * 2;
        rt_alloc_t *arr = (rt_alloc_t *)realloc(g_allocs, new_cap * sizeof(rt_alloc_t));
        if (!arr) return NULL;
        g_allocs = arr;
        g_alloc_cap = new_cap;
    }
    rt_alloc_t *e = &g_allocs[g_alloc_count++];
    memset(e, 0, sizeof(*e));
    e->alloc_id = ++g_next_alloc_id;
    e->addr = (uintptr_t)ptr;
    e->size = size;
    rt_strlcpy(e->file, file ? file : "", sizeof(e->file));
    e->line = line;
    rt_strlcpy(e->func, func ? func : "", sizeof(e->func));
    e->alloc_ts_ns = rt_rel_ns();
    e->active = 1;
    return e;
}

RT_NOINSTR static rt_alloc_t *rt_find_by_addr_locked(uintptr_t addr) {
    rt_alloc_t *latest_freed = NULL;
    for (size_t i = g_alloc_count; i > 0; i--) {
        rt_alloc_t *entry = &g_allocs[i - 1];
        if (entry->addr != addr) continue;
        if (entry->active) return entry;
        if (!latest_freed) latest_freed = entry;
    }
    return latest_freed;
}

RT_NOINSTR void *bb_rt_malloc(size_t size, const char *file, int line, const char *func) {
    int prev = g_in_hook;
    g_in_hook = 1;
    void *ptr = malloc(size);
    pthread_mutex_lock(&g_lock);
    rt_ensure_init_locked();
    if (ptr) {
        rt_alloc_t *e = rt_record_alloc_locked(ptr, size, file, line, func);
        uint64_t id = e ? e->alloc_id : 0;
        rt_emit_event_locked("ALLOCATION", func, 0, 0, id, (uintptr_t)ptr, 0, size, 0,
                             file, line, 0, 0, "malloc", NULL, 1);
    } else if (size > 0) {
        rt_emit_event_locked("MEMORY_WARNING", func, 0, 0, 0, 0, 0, size, 0,
                             file, line, 0, 0, "alloc_failed",
                             "BB_MALLOC returned NULL", 1);
    }
    pthread_mutex_unlock(&g_lock);
    g_in_hook = prev;
    return ptr;
}

RT_NOINSTR void *bb_rt_calloc(size_t nmemb, size_t size, const char *file, int line, const char *func) {
    int prev = g_in_hook;
    g_in_hook = 1;
    if (nmemb != 0 && size > SIZE_MAX / nmemb) {
        pthread_mutex_lock(&g_lock);
        rt_ensure_init_locked();
        rt_emit_event_locked("MEMORY_WARNING", func, 0, 0, 0, 0, 0, 0, 0,
                             file, line, 0, 0, "integer_overflow",
                             "BB_CALLOC multiplication overflow", 1);
        pthread_mutex_unlock(&g_lock);
        g_in_hook = prev;
        return NULL;
    }
    size_t total = nmemb * size;
    void *ptr = calloc(nmemb, size);
    pthread_mutex_lock(&g_lock);
    rt_ensure_init_locked();
    if (ptr) {
        rt_alloc_t *e = rt_record_alloc_locked(ptr, total, file, line, func);
        uint64_t id = e ? e->alloc_id : 0;
        rt_emit_event_locked("ALLOCATION", func, 0, 0, id, (uintptr_t)ptr, 0, total, 0,
                             file, line, 0, 0, "calloc", NULL, 1);
    } else if (total > 0) {
        rt_emit_event_locked("MEMORY_WARNING", func, 0, 0, 0, 0, 0, total, 0,
                             file, line, 0, 0, "alloc_failed",
                             "BB_CALLOC returned NULL", 1);
    }
    pthread_mutex_unlock(&g_lock);
    g_in_hook = prev;
    return ptr;
}

RT_NOINSTR void *bb_rt_realloc(void *ptr, size_t size, const char *file, int line, const char *func) {
    if (!ptr) {
        return bb_rt_malloc(size, file, line, func);
    }
    if (size == 0) {
        bb_rt_free(ptr, file, line, func);
        return NULL;
    }

    int prev = g_in_hook;
    g_in_hook = 1;
    pthread_mutex_lock(&g_lock);
    rt_ensure_init_locked();
    uintptr_t old_address = (uintptr_t)ptr;
    rt_alloc_t *existing = rt_find_by_addr_locked(old_address);
    uint64_t existing_id = existing ? existing->alloc_id : 0;
    size_t old_size = existing ? existing->size : 0;
    int was_active = (existing && existing->active);
    /* Keep the record stable while the old address can become available for reuse. */
    void *new_ptr = realloc(ptr, size);

    if (!new_ptr) {
        rt_emit_event_locked("MEMORY_WARNING", func, 0, 0, existing_id, old_address, 0,
                             size, old_size, file, line, 0, 0, "realloc_failed",
                             "BB_REALLOC failed and preserved original allocation", 1);
    } else {
        if (was_active) {
            existing->addr = (uintptr_t)new_ptr;
            existing->size = size;
            rt_emit_event_locked("REALLOCATION", func, 0, 0, existing->alloc_id,
                                 (uintptr_t)new_ptr, old_address, size, old_size,
                                 file, line, 0, 0, "realloc", NULL, 1);
        } else {
            rt_alloc_t *e = rt_record_alloc_locked(new_ptr, size, file, line, func);
            uint64_t id = e ? e->alloc_id : 0;
            rt_emit_event_locked("REALLOCATION", func, 0, 0, id,
                                 (uintptr_t)new_ptr, old_address, size, old_size,
                                 file, line, 0, 0, "realloc_untracked_origin", NULL, 1);
        }
    }
    pthread_mutex_unlock(&g_lock);
    g_in_hook = prev;
    return new_ptr;
}

RT_NOINSTR void bb_rt_free(void *ptr, const char *file, int line, const char *func) {
    if (!ptr) {
        return;
    }
    int prev = g_in_hook;
    g_in_hook = 1;
    pthread_mutex_lock(&g_lock);
    rt_ensure_init_locked();

    rt_alloc_t *e = rt_find_by_addr_locked((uintptr_t)ptr);
    if (e && e->active) {
        e->active = 0;
        rt_strlcpy(e->freed_file, file ? file : "", sizeof(e->freed_file));
        e->freed_line = line;
        rt_strlcpy(e->freed_func, func ? func : "", sizeof(e->freed_func));
        rt_emit_event_locked("DEALLOCATION", func, 0, 0, e->alloc_id,
                             (uintptr_t)ptr, 0, e->size, 0,
                             file, line, 0, 0, "free", NULL, 1);
        pthread_mutex_unlock(&g_lock);
        free(ptr);
        g_in_hook = prev;
        return;
    }

    if (e && !e->active) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "Double-free detected on alloc #%llu (originally allocated at %s:%d, previously freed at %s:%d)",
                 (unsigned long long)e->alloc_id, e->file, e->line, e->freed_file, e->freed_line);
        rt_emit_event_locked("MEMORY_WARNING", func, 0, 0, e->alloc_id,
                             (uintptr_t)ptr, 0, e->size, 0,
                             file, line, 0, 0, "double_free", msg, 1);
    } else {
        rt_emit_event_locked("MEMORY_WARNING", func, 0, 0, 0,
                             (uintptr_t)ptr, 0, 0, 0,
                             file, line, 0, 0, "invalid_free",
                             "Attempted BB_FREE on untracked or invalid pointer", 1);
    }

    pthread_mutex_unlock(&g_lock);
    g_in_hook = prev;
}

RT_NOINSTR void bb_rt_note(const char *category, const char *message,
                           const char *file, int line, const char *func) {
    int prev = g_in_hook;
    g_in_hook = 1;
    pthread_mutex_lock(&g_lock);
    rt_ensure_init_locked();
    rt_emit_event_locked("MEMORY_WARNING", func, 0, 0, 0, 0, 0, 0, 0,
                         file, line, 0, 0,
                         category ? category : "note",
                         message ? message : "", 1);
    pthread_mutex_unlock(&g_lock);
    g_in_hook = prev;
}
