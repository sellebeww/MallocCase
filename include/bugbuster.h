#ifndef BUGBUSTER_H
#define BUGBUSTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define BB_VERSION "1.0.0"
#define BB_MAX_PATH 1024

typedef enum {
    BB_MODE_TRACKED = 0,
    BB_MODE_SANITIZE = 1,
    BB_MODE_FULL = 2
} bb_mode_t;

typedef enum {
    BB_CONF_CONFIRMED = 0,
    BB_CONF_SUSPECTED = 1,
    BB_CONF_INFO = 2
} bb_confidence_t;

typedef enum {
    BB_SEV_CRITICAL = 0,
    BB_SEV_HIGH = 1,
    BB_SEV_MEDIUM = 2,
    BB_SEV_LOW = 3,
    BB_SEV_INFO = 4
} bb_severity_t;

typedef enum {
    BB_CAT_MEMORY_LEAK = 0,
    BB_CAT_DOUBLE_FREE,
    BB_CAT_INVALID_FREE,
    BB_CAT_USE_AFTER_FREE,
    BB_CAT_HEAP_OVERFLOW,
    BB_CAT_STACK_OVERFLOW,
    BB_CAT_INVALID_ACCESS,
    BB_CAT_UNDEFINED_BEHAVIOR,
    BB_CAT_PROCESS_CRASH,
    BB_CAT_TIMEOUT,
    BB_CAT_BUILD_ERROR,
    BB_CAT_CLEAN_RUN,
    BB_CAT_EXEC_ERROR,
    BB_CAT_NONZERO_EXIT
} bb_category_t;

typedef enum {
    BB_CMD_NONE = 0,
    BB_CMD_DOCTOR,
    BB_CMD_RUN,
    BB_CMD_REPORT,
    BB_CMD_DEMOS_LIST,
    BB_CMD_DEMOS_RUN,
    BB_CMD_HELP,
    BB_CMD_VERSION
} bb_command_t;

typedef struct {
    char compiler_path[BB_MAX_PATH];
    char compiler_id[64];
    char compiler_version[256];
    char platform[128];
    bool available;
    bool has_asan;
    bool has_ubsan;
    bool has_lsan;
    bool has_finstrument;
    bool has_export_dynamic;
    bool has_rdynamic;
} bb_toolchain_t;

typedef struct {
    bb_command_t command;
    bb_mode_t mode;
    char source_path[BB_MAX_PATH];
    char run_dir[BB_MAX_PATH];
    char output_base[BB_MAX_PATH];
    char demo_name[128];
    int timeout_sec;
    bool verbose;
    bool fail_on_findings;
    int target_argc;
    char **target_argv;
} bb_cli_opts_t;

typedef struct {
    const char *name;
    const char *source_relpath;
    const char *description;
    const char *expected_mechanism;
    const char *expected_result;
    const char *explanation;
    const char *suggested_fix;
    bb_mode_t recommended_mode;
} bb_demo_info_t;

/* CLI runner entry point */
int bb_cli_main(int argc, char **argv);
int bb_cli_parse(int argc, char **argv, bb_cli_opts_t *opts, char *err_buf, size_t err_cap);

/* Utilities */
uint64_t bb_now_ns(void);
void bb_format_iso_utc(char *buf, size_t cap);
void bb_strlcpy(char *dst, const char *src, size_t cap);
bool bb_file_exists(const char *path);
bool bb_dir_exists(const char *path);
int bb_mkdir_p(const char *path);
char *bb_read_entire_file(const char *path, size_t *out_len);
void bb_json_write_escaped(FILE *fp, const char *str);
void bb_json_append_escaped(char *dst, size_t cap, size_t *pos, const char *str);
const char *bb_mode_to_str(bb_mode_t mode);
bool bb_str_to_mode(const char *str, bb_mode_t *out_mode);
const char *bb_path_basename(const char *path);
int bb_resolve_project_path(const char *relpath, char *out, size_t cap);

/* Demonstration registry */
size_t bb_demos_count(void);
const bb_demo_info_t *bb_demos_get(size_t index);
const bb_demo_info_t *bb_demo_find(const char *name);

#endif /* BUGBUSTER_H */
