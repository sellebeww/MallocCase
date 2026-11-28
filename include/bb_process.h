#ifndef BB_PROCESS_H
#define BB_PROCESS_H

#include "bugbuster.h"
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool success;
    int exit_code;
    char compiler_used[256];
    char command_line[2048];
    char binary_path[BB_MAX_PATH];
    char build_log_path[BB_MAX_PATH];
} bb_compile_result_t;

typedef struct {
    bool started;
    bool exited_normally;
    bool signaled;
    bool timed_out;
    int exit_code;
    int term_signal;
    int harness_error;
    uint64_t duration_ns;
    char stdout_path[BB_MAX_PATH];
    char stderr_path[BB_MAX_PATH];
    char events_path[BB_MAX_PATH];
} bb_exec_result_t;

int bb_probe_toolchain(bb_toolchain_t *tc, bool verbose);
void bb_print_doctor(const bb_toolchain_t *tc);
int bb_allocate_run_dir(const char *base_dir, char *out_run_dir, size_t cap, char *out_case_id, size_t id_cap);

int bb_compile_target(const bb_toolchain_t *tc,
                      const char *source_path,
                      const char *run_dir,
                      bb_mode_t mode,
                      bool verbose,
                      bb_compile_result_t *res);

int bb_execute_target(const char *binary_path,
                      const char *run_dir,
                      bb_mode_t mode,
                      int timeout_sec,
                      int target_argc,
                      char **target_argv,
                      bb_exec_result_t *res);

#endif /* BB_PROCESS_H */
