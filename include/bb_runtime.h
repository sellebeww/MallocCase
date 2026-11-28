#ifndef BB_RUNTIME_H
#define BB_RUNTIME_H

#include <stddef.h>
#include <stdlib.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__) || defined(__clang__)
#define BB_NO_INSTRUMENT __attribute__((no_instrument_function))
#else
#define BB_NO_INSTRUMENT
#endif

BB_NO_INSTRUMENT void *bb_rt_malloc(size_t size, const char *file, int line, const char *func);
BB_NO_INSTRUMENT void *bb_rt_calloc(size_t nmemb, size_t size, const char *file, int line, const char *func);
BB_NO_INSTRUMENT void *bb_rt_realloc(void *ptr, size_t size, const char *file, int line, const char *func);
BB_NO_INSTRUMENT void bb_rt_free(void *ptr, const char *file, int line, const char *func);
BB_NO_INSTRUMENT void bb_rt_note(const char *category, const char *message, const char *file, int line, const char *func);

#ifdef BB_INSTRUMENT_MEMORY
#define BB_MALLOC(size) bb_rt_malloc((size), __FILE__, __LINE__, __func__)
#define BB_CALLOC(nmemb, size) bb_rt_calloc((nmemb), (size), __FILE__, __LINE__, __func__)
#define BB_REALLOC(ptr, size) bb_rt_realloc((ptr), (size), __FILE__, __LINE__, __func__)
#define BB_FREE(ptr) bb_rt_free((ptr), __FILE__, __LINE__, __func__)
#define BB_NOTE(cat, msg) bb_rt_note((cat), (msg), __FILE__, __LINE__, __func__)
#else
#define BB_MALLOC(size) malloc((size))
#define BB_CALLOC(nmemb, size) calloc((nmemb), (size))
#define BB_REALLOC(ptr, size) realloc((ptr), (size))
#define BB_FREE(ptr) free((ptr))
#define BB_NOTE(cat, msg) ((void)0)
#endif

#ifdef __cplusplus
}
#endif

#endif /* BB_RUNTIME_H */
