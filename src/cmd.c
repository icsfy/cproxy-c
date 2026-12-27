#include "cproxy.h"
#include <dirent.h>
#include <sys/syscall.h>

void cmd_init(CmdBuf *cmd, const char *prog) {
    cmd->argc = 0;
    cmd->overflow = false;
    cmd->argv[0] = NULL;
    if (prog) {
        cmd_add(cmd, prog);
    }
}

void cmd_add(CmdBuf *cmd, const char *arg) {
    if (!arg) return;
    if (cmd->argc >= CMD_MAX_ARGS - 1) {
        cmd->overflow = true;
        return;
    }
    cmd->argv[cmd->argc++] = arg;
    cmd->argv[cmd->argc] = NULL;
}

void cmd_add2(CmdBuf *cmd, const char *arg1, const char *arg2) {
    cmd_add(cmd, arg1);
    cmd_add(cmd, arg2);
}

static void cmd_format_for_log(const CmdBuf *cmd, char *buf, size_t size) {
    if (size == 0) return;
    size_t pos = 0;
    buf[0] = '\0';

    for (int i = 0; i < cmd->argc; i++) {
        const char *arg = cmd->argv[i];
        bool needs_quote = (arg[0] == '\0');
        for (const char *p = arg; *p; p++) {
            if (*p == ' ' || *p == '\t' || *p == '\'' || *p == '"' || *p == '\\') {
                needs_quote = true;
                break;
            }
        }

        if (i > 0 && pos < size - 1) {
            buf[pos++] = ' ';
        }
        if (!needs_quote) {
            int n = snprintf(buf + pos, size - pos, "%s", arg);
            if (n < 0 || (size_t)n >= size - pos) {
                pos = size - 1;
                break;
            }
            pos += (size_t)n;
        } else {
            if (pos < size - 1) buf[pos++] = '\'';
            for (const char *p = arg; *p && pos < size - 1; p++) {
                if (*p == '\'') {
                    int n = snprintf(buf + pos, size - pos, "'\\''");
                    if (n < 0 || (size_t)n >= size - pos) {
                        pos = size - 1;
                        break;
                    }
                    pos += (size_t)n;
                } else {
                    buf[pos++] = *p;
                }
            }
            if (pos < size - 1) buf[pos++] = '\'';
        }
    }
    buf[pos] = '\0';
}

static void setup_privileged_child_env(void) {
    // Reset signal mask and SIGPIPE so helper tools (iptables/ip) behave normally
    // (important when called from cleanup() which blocks all signals, and since parent ignores SIGPIPE).
    sigset_t empty;
    sigemptyset(&empty);
    sigprocmask(SIG_SETMASK, &empty, NULL);
    signal(SIGPIPE, SIG_DFL);

    if (setgid(getegid()) != 0) {
        perror("setgid failed in child");
    }
    if (setuid(geteuid()) != 0) {
        perror("setuid failed in child");
    }

    clearenv();
    setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1);
    setenv("LC_ALL", "C", 1);
}

static void redirect_stdin_devnull(void) {
    int devnull_in = open("/dev/null", O_RDONLY);
    if (devnull_in != -1) {
        if (devnull_in != STDIN_FILENO) {
            dup2(devnull_in, STDIN_FILENO);
            close(devnull_in);
        }
    }
}

static void close_inherited_fds(void) {
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3U, ~0U, 0U) == 0) {
        return;
    }
#endif
    DIR *dir = opendir("/proc/self/fd");
    if (dir) {
        int dfd = dirfd(dir);
        struct dirent *ent;
        while ((ent = readdir(dir)) != NULL) {
            long fd = -1;
            if (parse_strict_long(ent->d_name, 3, INT_MAX, &fd) == 0 && (int)fd != dfd) {
                close((int)fd);
            }
        }
        closedir(dir);
        return;
    }
    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 4096) max_fd = 1024;
    for (int fd = 3; fd < (int)max_fd; fd++) {
        close(fd);
    }
}

static int cmd_exec_internal(const CmdBuf *cmd, bool silent, bool is_probe) {
    if (cmd->overflow || cmd->argc <= 0) {
        if (!silent) log_error("Command argument list invalid or exceeded limit (%d)", CMD_MAX_ARGS - 1);
        return -1;
    }

    char log_buf[4096];
    bool need_log = (!is_probe && (g_ctx.verbose || g_ctx.dry_run));
    double start = 0;

    if (need_log) {
        cmd_format_for_log(cmd, log_buf, sizeof(log_buf));
        log_debug("Executing: %s", log_buf);
        if (g_ctx.dry_run) return 0;
        start = get_time_ms();
    }

    pid_t pid = fork();
    if (pid == 0) {
        setup_privileged_child_env();
        redirect_stdin_devnull();

        if ((silent && !g_ctx.verbose) || is_probe) {
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull != -1) {
                dup2(devnull, STDOUT_FILENO);
                dup2(devnull, STDERR_FILENO);
                if (devnull > STDERR_FILENO) close(devnull);
            }
        }
        close_inherited_fds();
        execvp(cmd->argv[0], (char *const *)cmd->argv);
        _exit(127);
    } else if (pid > 0) {
        int status;
        while (waitpid(pid, &status, 0) == -1) {
            if (errno != EINTR) {
                if (!is_probe && (!silent || g_ctx.verbose)) perror("waitpid failed");
                return -1;
            }
        }

        int exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (!is_probe && g_ctx.verbose) {
            double end = get_time_ms();
            if (WIFEXITED(status)) {
                log_debug("Command took %.2fms, exit code: %d", end - start, exit_code);
            } else if (WIFSIGNALED(status)) {
                log_debug("Command took %.2fms, terminated by signal: %d", end - start, WTERMSIG(status));
            } else {
                log_debug("Command took %.2fms, terminated abnormally", end - start);
            }
        }

        if (exit_code != 0) {
            bool killed_by_term_sig = (!g_keep_running && g_term_sig != 0 &&
                                       WIFSIGNALED(status) && WTERMSIG(status) == (int)g_term_sig);
            if (!is_probe && ((!silent && !killed_by_term_sig) || g_ctx.verbose)) {
                LogLevel lvl = (silent || killed_by_term_sig) ? LOG_LEVEL_DEBUG : LOG_LEVEL_ERROR;
                if (!need_log) cmd_format_for_log(cmd, log_buf, sizeof(log_buf));
                if (WIFEXITED(status)) {
                    log_msg(lvl, "Command returned %d: %s", exit_code, log_buf);
                } else if (WIFSIGNALED(status)) {
                    log_msg(lvl, "Command killed by signal %d: %s", WTERMSIG(status), log_buf);
                } else {
                    log_msg(lvl, "Command failed: %s", log_buf);
                }
            }
            return -1;
        }
        return 0;
    } else {
        if (!is_probe && (!silent || g_ctx.verbose)) perror("fork failed");
        return -1;
    }
}

int cmd_run(const CmdBuf *cmd, bool silent) {
    return cmd_exec_internal(cmd, silent, false);
}

int cmd_probe(const CmdBuf *cmd) {
    return cmd_exec_internal(cmd, true, true);
}

int cmd_run_args(bool silent, const char *prog, ...) {
    CmdBuf cmd;
    cmd_init(&cmd, prog);

    va_list args;
    va_start(args, prog);
    const char *arg;
    while ((arg = va_arg(args, const char *)) != NULL) {
        cmd_add(&cmd, arg);
    }
    va_end(args);

    return cmd_run(&cmd, silent);
}

FILE *cmd_popen(const CmdBuf *cmd, pid_t *pid_out) {
    *pid_out = -1;
    if (cmd->overflow || cmd->argc <= 0) {
        return NULL;
    }

    int fd[2];
    if (create_cloexec_pipe(fd) < 0) {
        return NULL;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(fd[0]);
        close(fd[1]);
        return NULL;
    }
    if (pid == 0) {
        setup_privileged_child_env();

        if (fd[0] != STDOUT_FILENO) close(fd[0]);
        if (fd[1] != STDOUT_FILENO) {
            dup2(fd[1], STDOUT_FILENO);
            close(fd[1]);
        } else {
            fcntl(STDOUT_FILENO, F_SETFD, 0);
        }
        redirect_stdin_devnull();

        if (!g_ctx.verbose) {
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull != -1) {
                if (devnull != STDERR_FILENO) {
                    dup2(devnull, STDERR_FILENO);
                    close(devnull);
                }
            }
        }

        close_inherited_fds();
        execvp(cmd->argv[0], (char *const *)cmd->argv);
        _exit(127);
    }
    close(fd[1]);
    FILE *f = fdopen(fd[0], "r");
    if (!f) {
        close(fd[0]);
        int status;
        while (waitpid(pid, &status, 0) == -1 && errno == EINTR);
        return NULL;
    }
    *pid_out = pid;
    return f;
}

void cmd_pclose(FILE *fp, pid_t pid) {
    if (fp) fclose(fp);
    if (pid > 0) {
        int status;
        while (waitpid(pid, &status, 0) == -1) {
            if (errno != EINTR) break;
        }
    }
}

int cmd_parse_iptables_rule(char *buf, const char **tokens, int max_tokens) {
    int count = 0;
    char *src = buf;
    char *dst = buf;

    while (*src) {
        while (*src == ' ' || *src == '\t') src++;
        if (!*src) break;

        if (count >= max_tokens) {
            return -1;
        }
        tokens[count++] = dst;

        while (*src && *src != ' ' && *src != '\t') {
            if (*src == '"') {
                src++;
                while (*src && *src != '"') {
                    if (*src == '\\' && src[1]) {
                        src++;
                    }
                    *dst++ = *src++;
                }
                if (*src == '"') src++;
            } else if (*src == '\'') {
                src++;
                while (*src && *src != '\'') {
                    *dst++ = *src++;
                }
                if (*src == '\'') src++;
            } else if (*src == '\\' && src[1]) {
                src++;
                *dst++ = *src++;
            } else {
                *dst++ = *src++;
            }
        }

        if (*src == ' ' || *src == '\t') {
            src++;
        }
        *dst++ = '\0';
    }
    return count;
}
