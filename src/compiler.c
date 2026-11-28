#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "bb_process.h"
#include "bugbuster.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int run_silent_cmd(char *const argv[], char *out_buf, size_t out_cap, const char *env_kv) {
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        if (env_kv) {
            char *eq = strchr(env_kv, '=');
            if (eq) {
                size_t klen = (size_t)(eq - env_kv);
                char key[128];
                if (klen < sizeof(key)) {
                    memcpy(key, env_kv, klen);
                    key[klen] = '\0';
                    setenv(key, eq + 1, 1);
                }
            }
        }
        execvp(argv[0], argv);
        _exit(127);
    }

    close(pipefd[1]);
    size_t total = 0;
    if (out_buf && out_cap > 0) {
        out_buf[0] = '\0';
    }
    char tmp[256];
    ssize_t n;
    while ((n = read(pipefd[0], tmp, sizeof(tmp))) > 0) {
        if (out_buf && out_cap > 1 && total + 1 < out_cap) {
            size_t avail = out_cap - 1 - total;
            size_t copy = (size_t)n < avail ? (size_t)n : avail;
            memcpy(out_buf + total, tmp, copy);
            total += copy;
            out_buf[total] = '\0';
        }
    }
    close(pipefd[0]);

    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited == pid && WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return -1;
}

static bool test_compiler_flag(const char *compiler,
                               const char *tmp_dir,
                               const char *src_path,
                               const char *flag1,
                               const char *flag2,
                               const char *run_env) {
    char exe_path[BB_MAX_PATH];
    snprintf(exe_path, sizeof(exe_path), "%s/probe_bin", tmp_dir);

    char *argv[12];
    int idx = 0;
    argv[idx++] = (char *)compiler;
    argv[idx++] = (char *)"-std=c17";
    if (flag1) argv[idx++] = (char *)flag1;
    if (flag2) argv[idx++] = (char *)flag2;
    argv[idx++] = (char *)src_path;
    argv[idx++] = (char *)"-o";
    argv[idx++] = exe_path;
    argv[idx] = NULL;

    if (run_silent_cmd(argv, NULL, 0, NULL) != 0) {
        unlink(exe_path);
        return false;
    }

    char *run_argv[2] = { exe_path, NULL };
    int rc = run_silent_cmd(run_argv, NULL, 0, run_env);
    unlink(exe_path);
    return rc == 0;
}

static bool find_compiler(char *out_path, size_t cap) {
    const char *env_cc = getenv("CC");
    const char *candidates[4] = { env_cc, "clang", "gcc", "cc" };
    for (size_t i = 0; i < 4; i++) {
        if (!candidates[i] || candidates[i][0] == '\0') {
            continue;
        }
        char *argv[3] = { (char *)candidates[i], (char *)"--version", NULL };
        char buf[256];
        if (run_silent_cmd(argv, buf, sizeof(buf), NULL) == 0) {
            bb_strlcpy(out_path, candidates[i], cap);
            return true;
        }
    }
    return false;
}

int bb_probe_toolchain(bb_toolchain_t *tc, bool verbose) {
    (void)verbose;
    if (!tc) {
        return -1;
    }
    memset(tc, 0, sizeof(*tc));

    struct utsname uts;
    if (uname(&uts) == 0) {
        snprintf(tc->platform, sizeof(tc->platform), "%s %s (%s)",
                 uts.sysname, uts.release, uts.machine);
    } else {
        bb_strlcpy(tc->platform, "POSIX", sizeof(tc->platform));
    }

    if (!find_compiler(tc->compiler_path, sizeof(tc->compiler_path))) {
        return -1;
    }
    tc->available = true;

    char ver_out[512];
    char *v_argv[3] = { tc->compiler_path, (char *)"--version", NULL };
    if (run_silent_cmd(v_argv, ver_out, sizeof(ver_out), NULL) == 0) {
        char *nl = strchr(ver_out, '\n');
        if (nl) *nl = '\0';
        bb_strlcpy(tc->compiler_version, ver_out, sizeof(tc->compiler_version));
        if (strstr(ver_out, "clang") != NULL || strstr(ver_out, "Apple") != NULL) {
            bb_strlcpy(tc->compiler_id, "clang", sizeof(tc->compiler_id));
        } else if (strstr(ver_out, "gcc") != NULL || strstr(ver_out, "GCC") != NULL) {
            bb_strlcpy(tc->compiler_id, "gcc", sizeof(tc->compiler_id));
        } else {
            bb_strlcpy(tc->compiler_id, "cc", sizeof(tc->compiler_id));
        }
    }

    char tmp_dir[] = "/tmp/bb_probe_XXXXXX";
    if (!mkdtemp(tmp_dir)) {
        return 0;
    }

    char probe_c[BB_MAX_PATH];
    snprintf(probe_c, sizeof(probe_c), "%s/probe.c", tmp_dir);
    FILE *fp = fopen(probe_c, "w");
    if (fp) {
        fputs("#include <stdlib.h>\n"
              "__attribute__((no_instrument_function)) void __cyg_profile_func_enter(void *a, void *b){(void)a;(void)b;}\n"
              "__attribute__((no_instrument_function)) void __cyg_profile_func_exit(void *a, void *b){(void)a;(void)b;}\n"
              "int main(void){ void *p = malloc(16); free(p); return 0; }\n", fp);
        fclose(fp);

        tc->has_asan = test_compiler_flag(tc->compiler_path, tmp_dir, probe_c, "-fsanitize=address", NULL, NULL);
        tc->has_ubsan = test_compiler_flag(tc->compiler_path, tmp_dir, probe_c, "-fsanitize=undefined", NULL, NULL);
        tc->has_lsan = test_compiler_flag(tc->compiler_path, tmp_dir, probe_c, "-fsanitize=leak", NULL, NULL);
        if (!tc->has_lsan && tc->has_asan) {
            tc->has_lsan = test_compiler_flag(tc->compiler_path, tmp_dir, probe_c,
                                              "-fsanitize=address", NULL, "ASAN_OPTIONS=detect_leaks=1");
        }
        tc->has_finstrument = test_compiler_flag(tc->compiler_path, tmp_dir, probe_c, "-finstrument-functions", NULL, NULL);
        tc->has_export_dynamic = test_compiler_flag(tc->compiler_path, tmp_dir, probe_c, "-Wl,-export_dynamic", NULL, NULL);
        tc->has_rdynamic = test_compiler_flag(tc->compiler_path, tmp_dir, probe_c, "-rdynamic", NULL, NULL);

        unlink(probe_c);
    }
    rmdir(tmp_dir);
    return 0;
}

void bb_print_doctor(const bb_toolchain_t *tc) {
    if (!tc) return;
    printf("=== BUGBUSTER Toolchain Doctor ===\n");
    printf("Platform           : %s\n", tc->platform);
    printf("Compiler           : %s\n", tc->available ? tc->compiler_path : "NOT FOUND");
    if (tc->available) {
        printf("Compiler Version   : %s\n", tc->compiler_version);
        printf("AddressSanitizer   : %s\n", tc->has_asan ? "SUPPORTED (-fsanitize=address)" : "UNAVAILABLE");
        printf("UndefinedSanitizer : %s\n", tc->has_ubsan ? "SUPPORTED (-fsanitize=undefined)" : "UNAVAILABLE");
        printf("LeakSanitizer      : %s\n", tc->has_lsan ? "SUPPORTED" : "UNAVAILABLE on this target (BB_* leak tracking active)");
        printf("Function Tracing   : %s\n", tc->has_finstrument ? "SUPPORTED (-finstrument-functions)" : "UNAVAILABLE");
        printf("Symbol Export      : %s\n",
               tc->has_export_dynamic ? "-Wl,-export_dynamic"
               : (tc->has_rdynamic ? "-rdynamic" : "default"));
    }
    printf("Modes Ready        : %s%s\n",
           tc->available ? "tracked, full" : "none",
           tc->has_asan || tc->has_ubsan || tc->has_lsan ? ", sanitize" : "");
}

static bool find_runtime_lib(char *out, size_t cap) {
    const char *candidates[4] = {
#ifdef BB_BUILD_LIB_DIR
        BB_BUILD_LIB_DIR "/libbb_runtime.a",
#else
        "build/libbb_runtime.a",
#endif
        "build/libbb_runtime.a",
        "./libbb_runtime.a",
        "../build/libbb_runtime.a"
    };
    for (size_t i = 0; i < 4; i++) {
        if (bb_file_exists(candidates[i])) {
            bb_strlcpy(out, candidates[i], cap);
            return true;
        }
    }
    return false;
}

static bool find_include_dir(char *out, size_t cap) {
    const char *candidates[3] = {
#ifdef BB_INCLUDE_DIR
        BB_INCLUDE_DIR,
#else
        "include",
#endif
        "include",
        "../include"
    };
    for (size_t i = 0; i < 3; i++) {
        char hdr[BB_MAX_PATH];
        snprintf(hdr, sizeof(hdr), "%s/bb_runtime.h", candidates[i]);
        if (bb_file_exists(hdr)) {
            bb_strlcpy(out, candidates[i], cap);
            return true;
        }
    }
    return false;
}

int bb_compile_target(const bb_toolchain_t *tc,
                      const char *source_path,
                      const char *run_dir,
                      bb_mode_t mode,
                      bool verbose,
                      bb_compile_result_t *res) {
    if (!tc || !tc->available || !source_path || !run_dir || !res) {
        return -1;
    }
    memset(res, 0, sizeof(*res));
    bb_strlcpy(res->compiler_used, tc->compiler_path, sizeof(res->compiler_used));
    snprintf(res->binary_path, sizeof(res->binary_path), "%s/target.bin", run_dir);
    snprintf(res->build_log_path, sizeof(res->build_log_path), "%s/build.log", run_dir);

    char inc_dir[BB_MAX_PATH];
    char inc_flag[BB_MAX_PATH + 4];
    if (!find_include_dir(inc_dir, sizeof(inc_dir))) {
        bb_strlcpy(inc_dir, "include", sizeof(inc_dir));
    }
    snprintf(inc_flag, sizeof(inc_flag), "-I%s", inc_dir);

    char runtime_lib[BB_MAX_PATH];
    bool need_runtime = (mode == BB_MODE_TRACKED || mode == BB_MODE_FULL);
    bool have_runtime = find_runtime_lib(runtime_lib, sizeof(runtime_lib));
    if (need_runtime && !have_runtime) {
        FILE *bfp = fopen(res->build_log_path, "w");
        if (bfp) {
            fprintf(bfp, "BUGBUSTER error: could not locate libbb_runtime.a\n");
            fclose(bfp);
        }
        res->success = false;
        res->exit_code = 1;
        return -1;
    }

    char *argv[32];
    int idx = 0;
    argv[idx++] = (char *)tc->compiler_path;
    argv[idx++] = (char *)"-std=c17";
    argv[idx++] = (char *)"-g";
    argv[idx++] = (char *)"-O0";
    argv[idx++] = (char *)"-fno-omit-frame-pointer";
    argv[idx++] = (char *)"-Wall";
    argv[idx++] = (char *)"-Wextra";
    argv[idx++] = inc_flag;

    if (mode == BB_MODE_TRACKED || mode == BB_MODE_FULL) {
        argv[idx++] = (char *)"-DBB_INSTRUMENT_MEMORY";
        if (tc->has_finstrument) {
            argv[idx++] = (char *)"-finstrument-functions";
        }
    }

    if (mode == BB_MODE_SANITIZE || mode == BB_MODE_FULL) {
        if (tc->has_asan && tc->has_ubsan) {
            argv[idx++] = (char *)"-fsanitize=address,undefined";
        } else if (tc->has_asan) {
            argv[idx++] = (char *)"-fsanitize=address";
        } else if (tc->has_ubsan) {
            argv[idx++] = (char *)"-fsanitize=undefined";
        }
        if (tc->has_lsan && !tc->has_asan) {
            argv[idx++] = (char *)"-fsanitize=leak";
        }
    }

    if (need_runtime) {
        if (tc->has_export_dynamic) {
            argv[idx++] = (char *)"-Wl,-export_dynamic";
        } else if (tc->has_rdynamic) {
            argv[idx++] = (char *)"-rdynamic";
        }
    }

    argv[idx++] = (char *)source_path;
    if (need_runtime) {
        argv[idx++] = runtime_lib;
        argv[idx++] = (char *)"-lpthread";
#if !defined(__APPLE__)
        argv[idx++] = (char *)"-ldl";
#endif
    }
    argv[idx++] = (char *)"-o";
    argv[idx++] = res->binary_path;
    argv[idx] = NULL;

    size_t pos = 0;
    for (int i = 0; i < idx; i++) {
        int n = snprintf(res->command_line + pos, sizeof(res->command_line) - pos,
                         "%s%s", i == 0 ? "" : " ", argv[i]);
        if (n > 0 && pos + (size_t)n < sizeof(res->command_line)) {
            pos += (size_t)n;
        }
    }

    int log_fd = open(res->build_log_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (log_fd < 0) {
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(log_fd);
        return -1;
    }
    if (pid == 0) {
        dup2(log_fd, STDOUT_FILENO);
        dup2(log_fd, STDERR_FILENO);
        close(log_fd);
        execvp(argv[0], argv);
        _exit(127);
    }

    close(log_fd);
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != pid) return -1;

    if (WIFEXITED(status)) {
        res->exit_code = WEXITSTATUS(status);
        res->success = (res->exit_code == 0);
    } else {
        res->exit_code = 1;
        res->success = false;
    }

    if (verbose) {
        printf("[compile] %s (exit=%d)\n", res->command_line, res->exit_code);
    }
    return 0;
}
