#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "bugbuster.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static const bb_demo_info_t g_demos[] = {
    {
        "memory-leak",
        "examples/memory_leak.c",
        "Allocates user session records via BB_MALLOC and loses the pointer before freeing.",
        "Explicit BB_* tracking (LEAK_SUMMARY) and LeakSanitizer where supported",
        "Detects unfreed heap allocation(s) remaining active at program exit",
        "A buffer allocated inside create_session() is overwritten or returned and discarded without a matching BB_FREE().",
        "Ensure every ownership path calls BB_FREE() before returning or reassigning the pointer.",
        BB_MODE_FULL
    },
    {
        "double-free",
        "examples/double_free.c",
        "Releases the same heap allocation twice across two cleanup routines.",
        "BB_FREE controlled interception (tracked/full) or AddressSanitizer (sanitize)",
        "Detects duplicate deallocation of the same heap address",
        "cleanup_primary() frees the buffer, and cleanup_fallback() attempts to free the same pointer again without nullifying it.",
        "Set pointers to NULL immediately after freeing and establish single-owner cleanup responsibilities.",
        BB_MODE_FULL
    },
    {
        "use-after-free",
        "examples/use_after_free.c",
        "Reads from a heap-allocated user struct after delete_user() has freed it.",
        "AddressSanitizer + BUGBUSTER causal address correlation",
        "CONFIRMED heap-use-after-free correlated to original allocation and free events",
        "A dangling pointer to a freed User object is dereferenced after delete_user() released the block.",
        "Invalidate or NULL out aliases when freeing objects, or extend object lifetime until all readers finish.",
        BB_MODE_FULL
    },
    {
        "heap-overflow",
        "examples/heap_overflow.c",
        "Writes past the end of a heap-allocated byte buffer.",
        "AddressSanitizer heap-buffer-overflow detection",
        "CONFIRMED heap-buffer-overflow with exact byte offset and allocation site",
        "A copy loop writes 32 bytes into a 16-byte heap buffer, corrupting adjacent heap redzone/metadata.",
        "Bound loop indices and memcpy/snprintf lengths strictly by the allocated buffer capacity.",
        BB_MODE_FULL
    },
    {
        "stack-overflow",
        "examples/stack_overflow.c",
        "Writes past the bounds of a fixed-size stack array.",
        "AddressSanitizer stack-buffer-overflow detection",
        "CONFIRMED stack-buffer-overflow with stack frame and source location",
        "fill_packet() writes beyond the 8-element stack array bounds, corrupting the stack frame.",
        "Validate array indices against sizeof(buf) / sizeof(buf[0]) before writing.",
        BB_MODE_FULL
    },
    {
        "invalid-access",
        "examples/invalid_memory_access.c",
        "Dereferences a NULL/invalid pointer inside a helper function.",
        "AddressSanitizer / UBSan / OS signal capture",
        "CONFIRMED invalid memory access / SEGV diagnostic with causal call stack",
        "process_record() dereferences a NULL pointer returned by a failed lookup without checking.",
        "Always check pointers for NULL before dereferencing and handle lookup failures cleanly.",
        BB_MODE_FULL
    },
    {
        "normal",
        "examples/normal_program.c",
        "Well-behaved C program that allocates, reallocates, uses, and cleanly frees all memory.",
        "BB_* memory forensics + -finstrument-functions + Sanitizers",
        "Zero bugs detected; clean exit with balanced allocation/deallocation statistics",
        "All dynamic allocations are properly bounded, resized safely, and released prior to exit.",
        "No fix needed; serves as a clean baseline.",
        BB_MODE_FULL
    }
};

uint64_t bb_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

void bb_format_iso_utc(char *buf, size_t cap) {
    if (!buf || cap == 0) {
        return;
    }
    time_t now = time(NULL);
    struct tm tm_utc;
    if (gmtime_r(&now, &tm_utc) == NULL) {
        bb_strlcpy(buf, "1970-01-01T00:00:00Z", cap);
        return;
    }
    strftime(buf, cap, "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
}

void bb_strlcpy(char *dst, const char *src, size_t cap) {
    if (!dst || cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= cap) {
        len = cap - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

bool bb_file_exists(const char *path) {
    struct stat st;
    if (!path || stat(path, &st) != 0) {
        return false;
    }
    return S_ISREG(st.st_mode);
}

bool bb_dir_exists(const char *path) {
    struct stat st;
    if (!path || stat(path, &st) != 0) {
        return false;
    }
    return S_ISDIR(st.st_mode);
}

int bb_mkdir_p(const char *path) {
    if (!path || path[0] == '\0') {
        return -1;
    }
    char tmp[BB_MAX_PATH];
    bb_strlcpy(tmp, path, sizeof(tmp));
    size_t len = strlen(tmp);
    if (len > 1 && tmp[len - 1] == '/') {
        tmp[len - 1] = '\0';
    }
    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return -1;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

char *bb_read_entire_file(const char *path, size_t *out_len) {
    if (out_len) {
        *out_len = 0;
    }
    if (!path) {
        return NULL;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long sz = ftell(fp);
    if (sz < 0) {
        fclose(fp);
        return NULL;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }
    size_t alloc_sz = (size_t)sz + 1;
    char *buf = (char *)malloc(alloc_sz);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t nread = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[nread] = '\0';
    if (out_len) {
        *out_len = nread;
    }
    return buf;
}

void bb_json_write_escaped(FILE *fp, const char *str) {
    if (!fp) {
        return;
    }
    fputc('"', fp);
    if (str) {
        for (const unsigned char *p = (const unsigned char *)str; *p != '\0'; p++) {
            unsigned char c = *p;
            switch (c) {
                case '"':  fputs("\\\"", fp); break;
                case '\\': fputs("\\\\", fp); break;
                case '\b': fputs("\\b", fp); break;
                case '\f': fputs("\\f", fp); break;
                case '\n': fputs("\\n", fp); break;
                case '\r': fputs("\\r", fp); break;
                case '\t': fputs("\\t", fp); break;
                default:
                    if (c < 0x20) {
                        fprintf(fp, "\\u%04x", (unsigned int)c);
                    } else {
                        fputc((int)c, fp);
                    }
                    break;
            }
        }
    }
    fputc('"', fp);
}

void bb_json_append_escaped(char *dst, size_t cap, size_t *pos, const char *str) {
    if (!dst || !pos || *pos >= cap) {
        return;
    }
    auto_append:
    (void)0;
    #define APPEND_CH(ch) do { \
        if (*pos + 1 < cap) { dst[(*pos)++] = (ch); } \
    } while (0)

    APPEND_CH('"');
    if (str) {
        for (const unsigned char *p = (const unsigned char *)str; *p != '\0'; p++) {
            unsigned char c = *p;
            switch (c) {
                case '"':  APPEND_CH('\\'); APPEND_CH('"'); break;
                case '\\': APPEND_CH('\\'); APPEND_CH('\\'); break;
                case '\b': APPEND_CH('\\'); APPEND_CH('b'); break;
                case '\f': APPEND_CH('\\'); APPEND_CH('f'); break;
                case '\n': APPEND_CH('\\'); APPEND_CH('n'); break;
                case '\r': APPEND_CH('\\'); APPEND_CH('r'); break;
                case '\t': APPEND_CH('\\'); APPEND_CH('t'); break;
                default:
                    if (c < 0x20) {
                        char esc[8];
                        snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)c);
                        for (size_t i = 0; esc[i] != '\0'; i++) {
                            APPEND_CH(esc[i]);
                        }
                    } else {
                        APPEND_CH((char)c);
                    }
                    break;
            }
        }
    }
    APPEND_CH('"');
    dst[*pos] = '\0';
    #undef APPEND_CH
    if (0) {
        goto auto_append;
    }
}

const char *bb_mode_to_str(bb_mode_t mode) {
    switch (mode) {
        case BB_MODE_TRACKED:  return "tracked";
        case BB_MODE_SANITIZE: return "sanitize";
        case BB_MODE_FULL:     return "full";
        default:               return "unknown";
    }
}

bool bb_str_to_mode(const char *str, bb_mode_t *out_mode) {
    if (!str || !out_mode) {
        return false;
    }
    if (strcmp(str, "tracked") == 0) {
        *out_mode = BB_MODE_TRACKED;
        return true;
    }
    if (strcmp(str, "sanitize") == 0) {
        *out_mode = BB_MODE_SANITIZE;
        return true;
    }
    if (strcmp(str, "full") == 0) {
        *out_mode = BB_MODE_FULL;
        return true;
    }
    return false;
}

const char *bb_path_basename(const char *path) {
    if (!path) {
        return "";
    }
    const char *slash = strrchr(path, '/');
    return slash ? (slash + 1) : path;
}

int bb_resolve_project_path(const char *relpath, char *out, size_t cap) {
    if (!relpath || !out || cap == 0) {
        return -1;
    }
    if (bb_file_exists(relpath) || bb_dir_exists(relpath)) {
        bb_strlcpy(out, relpath, cap);
        return 0;
    }
#ifdef BB_PROJECT_ROOT
    char candidate[BB_MAX_PATH];
    snprintf(candidate, sizeof(candidate), "%s/%s", BB_PROJECT_ROOT, relpath);
    if (bb_file_exists(candidate) || bb_dir_exists(candidate)) {
        bb_strlcpy(out, candidate, cap);
        return 0;
    }
#endif
    return -1;
}

size_t bb_demos_count(void) {
    return sizeof(g_demos) / sizeof(g_demos[0]);
}

const bb_demo_info_t *bb_demos_get(size_t index) {
    if (index >= bb_demos_count()) {
        return NULL;
    }
    return &g_demos[index];
}

const bb_demo_info_t *bb_demo_find(const char *name) {
    if (!name) {
        return NULL;
    }
    for (size_t i = 0; i < bb_demos_count(); i++) {
        if (strcmp(g_demos[i].name, name) == 0) {
            return &g_demos[i];
        }
    }
    return NULL;
}
