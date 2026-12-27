#include "cproxy.h"
#include <sys/syscall.h>
#include <poll.h>

#ifndef SYS_pidfd_open
#ifdef __NR_pidfd_open
#define SYS_pidfd_open __NR_pidfd_open
#else
#define SYS_pidfd_open 434
#endif
#endif

static int my_pidfd_open(pid_t pid, unsigned int flags) {
    return (int)syscall(SYS_pidfd_open, pid, flags);
}

void drop_privileges(void) {
    uid_t ruid = getuid();
    gid_t rgid = getgid();

    if (ruid != 0) {
        // SetUID execution: strictly drop real, effective, and saved IDs back to the
        // invoking user. Never trust SUDO_* or re-read /etc/group (initgroups would
        // restore dropped supplementary groups), and preserve the caller's environment.
        if (setresgid(rgid, rgid, rgid) != 0) {
            perror("setresgid failed");
            _exit(1);
        }
        if (setresuid(ruid, ruid, ruid) != 0) {
            perror("setresuid failed");
            _exit(1);
        }
        return;
    }

    // Invoked as real root: drop to --user or SUDO_UID/SUDO_GID if present.
    const char *sudo_user = getenv("SUDO_USER");
    const char *sudo_uid_str = getenv("SUDO_UID");
    const char *sudo_gid_str = getenv("SUDO_GID");

    uid_t target_uid = 0;
    gid_t target_gid = 0;
    struct passwd *pw = NULL;
    bool should_switch = false;

    if (g_ctx.run_as_user[0] != '\0') {
        pw = getpwnam(g_ctx.run_as_user);
        if (!pw) {
            fprintf(stderr, "Error: User '%s' not found.\n", g_ctx.run_as_user);
            _exit(1);
        }
        target_uid = pw->pw_uid;
        target_gid = pw->pw_gid;
        should_switch = true;
    } else if (sudo_user && sudo_uid_str && sudo_gid_str) {
        const long max_id = (sizeof(long) > sizeof(unsigned int)) ? (long)(UINT_MAX - 1U) : LONG_MAX;
        long parsed_uid = 0, parsed_gid = 0;
        if (parse_strict_long(sudo_uid_str, 0, max_id, &parsed_uid) != 0 ||
            parse_strict_long(sudo_gid_str, 0, max_id, &parsed_gid) != 0) {
            fprintf(stderr, "Error: Invalid SUDO_UID/SUDO_GID values.\n");
            _exit(1);
        }
        target_uid = (uid_t)parsed_uid;
        target_gid = (gid_t)parsed_gid;
        if (sudo_user[0] != '\0') {
            pw = getpwnam(sudo_user);
            if (pw && pw->pw_uid != target_uid) {
                pw = NULL;
            }
        }
        if (!pw) {
            pw = getpwuid(target_uid);
        }
        should_switch = true;
    }

    if (!should_switch) {
        return;
    }

    if (pw) {
        if (initgroups(pw->pw_name, target_gid) != 0) {
            perror("initgroups failed");
            _exit(1);
        }
    } else {
        if (setgroups(1, &target_gid) != 0) {
            perror("setgroups failed");
            _exit(1);
        }
    }

    if (setresgid(target_gid, target_gid, target_gid) != 0) {
        perror("setresgid failed");
        _exit(1);
    }
    if (setresuid(target_uid, target_uid, target_uid) != 0) {
        perror("setresuid failed");
        _exit(1);
    }

    if (pw) {
        // Under sudo without --user, preserve custom HOME passed via sudo -E while
        // still fixing default sudo's HOME=/root reset for non-root users.
        const char *cur_home = getenv("HOME");
        bool overwrite_home = (g_ctx.run_as_user[0] != '\0') ||
                              !cur_home || cur_home[0] == '\0' ||
                              (target_uid != 0 && strcmp(cur_home, "/root") == 0);
        if (overwrite_home) {
            setenv("HOME", pw->pw_dir, 1);
        }
        setenv("USER", pw->pw_name, 1);
        setenv("LOGNAME", pw->pw_name, 1);
        if (pw->pw_shell && pw->pw_shell[0]) {
            setenv("SHELL", pw->pw_shell, 1);
        }

        // Restore XDG_RUNTIME_DIR which is often stripped by sudo
        // and required by many user-space Linux programs (DBus, PulseAudio, etc.).
        // Only expose it if the runtime directory actually exists and belongs to target_uid.
        char xdg_dir[64];
        snprintf(xdg_dir, sizeof(xdg_dir), "/run/user/%u", target_uid);
        struct stat st;
        bool valid_xdg = (stat(xdg_dir, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == target_uid);
        if (g_ctx.run_as_user[0] != '\0') {
            if (valid_xdg) {
                setenv("XDG_RUNTIME_DIR", xdg_dir, 1);
            } else {
                unsetenv("XDG_RUNTIME_DIR");
            }
        } else if (valid_xdg) {
            setenv("XDG_RUNTIME_DIR", xdg_dir, 0); // 0 = don't overwrite if user passed it via sudo -E
        }
    }

    // Unset SUDO_* variables so the child process doesn't behave unexpectedly
    unsetenv("SUDO_USER");
    unsetenv("SUDO_UID");
    unsetenv("SUDO_GID");
    unsetenv("SUDO_COMMAND");
}

static bool is_pidfd_exited(int pidfd) {
    if (pidfd < 0) return false;
    struct pollfd pfd = { .fd = pidfd, .events = POLLIN };
    int ret;
    while ((ret = poll(&pfd, 1, 0)) < 0 && errno == EINTR);
    return ret > 0;
}

static int verify_pid_uid(pid_t pid) {
    if (getuid() == 0) return 0; // root can attach to anything

    char path[256];
    snprintf(path, sizeof(path), "/proc/%d", pid);
    struct stat st;
    if (stat(path, &st) != 0) {
        log_error("Could not access PID %d", pid);
        return -1;
    }

    if (st.st_uid != getuid()) {
        log_error("Permission denied: You do not own PID %d", pid);
        return -1;
    }
    return 0;
}

int wait_for_process(pid_t pid) {
    int pidfd = g_ctx.target_pidfd;
    bool owns_pidfd = false;
    if (pidfd < 0) {
        pidfd = my_pidfd_open(pid, 0);
        owns_pidfd = (pidfd >= 0);
    }
    if (pidfd >= 0) {
        log_debug("Using pidfd to monitor PID %d", pid);
        struct pollfd pfd = { .fd = pidfd, .events = POLLIN };
        while (g_keep_running) {
            int ret = poll(&pfd, 1, 200);
            if (ret > 0) {
                if (owns_pidfd) close(pidfd);
                return 0; // Exited
            }
            if (ret < 0 && errno != EINTR) {
                log_error("poll pidfd failed");
                break;
            }
        }
        if (owns_pidfd) close(pidfd);
    } else {
        log_debug("Falling back to polling for PID %d", pid);
        while (g_keep_running) {
            if (!is_pid_alive(pid)) break;
            usleep(100000);
        }
    }
    return 0;
}

int check_process_ownership(pid_t pid) {
    if (g_ctx.target_pidfd >= 0) {
        close(g_ctx.target_pidfd);
        g_ctx.target_pidfd = -1;
    }

    int pidfd = my_pidfd_open(pid, 0);
    if (!is_pid_alive(pid) || is_pidfd_exited(pidfd)) {
        if (pidfd >= 0) close(pidfd);
        log_error("Target PID %d does not exist or is not running", pid);
        return -1;
    }

    if (verify_pid_uid(pid) != 0) {
        if (pidfd >= 0) close(pidfd);
        return -1;
    }

    if (is_pidfd_exited(pidfd)) {
        close(pidfd);
        log_error("Target PID %d exited during validation", pid);
        return -1;
    }

    g_ctx.target_pidfd = pidfd;
    return 0;
}

int verify_attached_process_ownership(pid_t pid) {
    if (is_pidfd_exited(g_ctx.target_pidfd) || !is_pid_alive(pid)) {
        log_error("Target PID %d exited before attachment completed", pid);
        return -1;
    }
    if (verify_pid_uid(pid) != 0) {
        return -1;
    }
    if (is_pidfd_exited(g_ctx.target_pidfd)) {
        log_error("Target PID %d exited during attachment", pid);
        return -1;
    }
    return 0;
}
