#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "bb_process.h"
#include "bugbuster.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static pid_t wait_for_target(pid_t pid, int *status, int options) {
    pid_t result;
    do {
        result = waitpid(pid, status, options);
    } while (result < 0 && errno == EINTR);
    return result;
}

static void notify_launch_error(int fd, int error) {
    ssize_t result;
    do {
        result = write(fd, &error, sizeof(error));
    } while (result < 0 && errno == EINTR);
    _exit(127);
}

int bb_allocate_run_dir(const char *base_dir, char *out_run_dir, size_t cap, char *out_case_id, size_t id_cap) {
    if (!base_dir || !out_run_dir || cap == 0 || !out_case_id || id_cap == 0) {
        return -1;
    }
    /* Reserve space for the run ID and the longest artifact suffix. */
    if (strlen(base_dir) + sizeof("/run_99999/case_meta.txt") > BB_MAX_PATH ||
        id_cap < sizeof("run_001") || bb_mkdir_p(base_dir) != 0) {
        return -1;
    }

    for (unsigned int num = 1; num < 100000; num++) {
        char id_buf[32];
        char dir_buf[BB_MAX_PATH];
        snprintf(id_buf, sizeof(id_buf), "run_%03u", num);
        int length = snprintf(dir_buf, sizeof(dir_buf), "%s/%s", base_dir, id_buf);
        if (length < 0 || (size_t)length >= cap || (size_t)length >= sizeof(dir_buf) ||
            strlen(id_buf) >= id_cap) return -1;
        if (mkdir(dir_buf, 0755) == 0) {
            bb_strlcpy(out_run_dir, dir_buf, cap);
            bb_strlcpy(out_case_id, id_buf, id_cap);
            return 0;
        }
        if (errno != EEXIST) {
            return -1;
        }
    }
    return -1;
}

int bb_execute_target(const char *binary_path,
                      const char *run_dir,
                      bb_mode_t mode,
                      int timeout_sec,
                      int target_argc,
                      char **target_argv,
                      bb_exec_result_t *res) {
    if (!binary_path || !run_dir || !res || target_argc < 0 ||
        (target_argc > 0 && !target_argv)) {
        return -1;
    }
    memset(res, 0, sizeof(*res));
    snprintf(res->stdout_path, sizeof(res->stdout_path), "%s/stdout.log", run_dir);
    snprintf(res->stderr_path, sizeof(res->stderr_path), "%s/stderr.log", run_dir);
    snprintf(res->events_path, sizeof(res->events_path), "%s/events.jsonl", run_dir);

    if (timeout_sec <= 0) {
        timeout_sec = 10;
    }

    int launch_pipe[2];
    if (pipe(launch_pipe) != 0) {
        res->harness_error = errno;
        return -1;
    }
    int launch_fd = fcntl(launch_pipe[1], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    close(launch_pipe[1]);
    if (launch_fd < 0) {
        res->harness_error = errno;
        close(launch_pipe[0]);
        return -1;
    }
    launch_pipe[1] = launch_fd;

    uint64_t start_ns = bb_now_ns();
    pid_t pid = fork();
    if (pid < 0) {
        res->harness_error = errno;
        close(launch_pipe[0]);
        close(launch_pipe[1]);
        return -1;
    }

    if (pid == 0) {
        close(launch_pipe[0]);
        if (setpgid(0, 0) != 0) notify_launch_error(launch_pipe[1], errno);
        int out_fd = open(res->stdout_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (out_fd < 0 || dup2(out_fd, STDOUT_FILENO) < 0) {
            notify_launch_error(launch_pipe[1], errno);
        }
        if (out_fd != STDOUT_FILENO) close(out_fd);
        int err_fd = open(res->stderr_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (err_fd < 0 || dup2(err_fd, STDERR_FILENO) < 0) {
            notify_launch_error(launch_pipe[1], errno);
        }
        if (err_fd != STDERR_FILENO) close(err_fd);

        if (isatty(STDIN_FILENO)) {
            int input_fd = open("/dev/null", O_RDONLY);
            if (input_fd < 0 || dup2(input_fd, STDIN_FILENO) < 0) {
                notify_launch_error(launch_pipe[1], errno);
            }
            if (input_fd != STDIN_FILENO) close(input_fd);
        }
        if (setenv("BB_EVENT_LOG", res->events_path, 1) != 0 ||
            setenv("BB_INSTALL_SIGNALS", (mode == BB_MODE_TRACKED) ? "1" : "0", 1) != 0 ||
            setenv("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=0", 1) != 0) {
            notify_launch_error(launch_pipe[1], errno);
        }
#if defined(__APPLE__)
        const char *asan_options = "detect_leaks=0:abort_on_error=1:symbolize=1";
#else
        const char *asan_options = "detect_leaks=1:abort_on_error=1:symbolize=1";
#endif
        if (setenv("ASAN_OPTIONS", asan_options, 1) != 0) notify_launch_error(launch_pipe[1], errno);

        size_t total_args = (size_t)(target_argc > 0 ? target_argc : 0) + 2;
        char **exec_args = (char **)calloc(total_args, sizeof(char *));
        if (!exec_args) {
            notify_launch_error(launch_pipe[1], errno);
        }
        exec_args[0] = (char *)binary_path;
        for (int i = 0; i < target_argc; i++) {
            exec_args[i + 1] = target_argv[i];
        }
        exec_args[total_args - 1] = NULL;
        execv(binary_path, exec_args);
        notify_launch_error(launch_pipe[1], errno);
    }

    close(launch_pipe[1]);
    /* Both sides try to establish the group before timeout handling. */
    (void)setpgid(pid, pid);

    uint64_t deadline_ns = start_ns + (uint64_t)timeout_sec * 1000000000ULL;
    int status = 0;
    bool reaped = false;

    while (!reaped) {
        pid_t w = wait_for_target(pid, &status, WNOHANG);
        if (w == pid) {
            reaped = true;
            break;
        }
        if (w < 0) {
            res->harness_error = errno;
            break;
        }
        if (bb_now_ns() >= deadline_ns) {
            res->timed_out = true;
            if (kill(-pid, SIGTERM) != 0) (void)kill(pid, SIGTERM);
            struct timespec grace = { 0, 150000000L }; /* 150 ms */
            nanosleep(&grace, NULL);
            /* Keep the group leader unreaped until the whole group is signaled. */
            if (kill(-pid, SIGKILL) != 0) (void)kill(pid, SIGKILL);
            reaped = wait_for_target(pid, &status, 0) == pid;
            if (!reaped) res->harness_error = errno;
            break;
        }
        struct timespec poll_sleep = { 0, 10000000L }; /* 10 ms */
        nanosleep(&poll_sleep, NULL);
    }

    res->duration_ns = bb_now_ns() - start_ns;
    if (reaped) {
        int launch_error = 0;
        ssize_t received;
        do {
            received = read(launch_pipe[0], &launch_error, sizeof(launch_error));
        } while (received < 0 && errno == EINTR);
        if (received != 0) {
            res->harness_error = received == (ssize_t)sizeof(launch_error) ? launch_error : EIO;
        } else {
            res->started = true;
        }
    }
    close(launch_pipe[0]);
    if (res->harness_error) return -1;
    if (reaped) {
        if (WIFEXITED(status)) {
            res->exited_normally = true;
            res->exit_code = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
            res->signaled = true;
            res->term_signal = WTERMSIG(status);
            res->exit_code = 128 + res->term_signal;
        }
    }
    return 0;
}
