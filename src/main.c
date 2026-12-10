#include "cproxy.h"
#include <sched.h>
#include <sys/mount.h>

// Zero-initialized in .bss to keep on-disk binary minimal; defaults set in init_context().
Context g_ctx;

volatile sig_atomic_t g_keep_running = 1;

void init_context(Context *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->port = 1080;
    ctx->mode = MODE_REDIRECT;
    ctx->invoked_as_setuid = (getuid() != 0);
}

static void sig_handler(int sig) {
    (void)sig;
    g_keep_running = 0;
}

void do_clean_stale(void) {
    log_info("Cleaning up stale iptables rules and cgroups...");
    cleanup_stale_iptables();
    cleanup_stale_cgroups();
}

static char **s_target_argv = NULL;
static int s_target_argc = 0;

void cleanup(void) {
    static int cleaned_up = 0;
    if (cleaned_up) return;
    cleaned_up = 1;

    sigset_t set;
    sigfillset(&set);
    sigprocmask(SIG_BLOCK, &set, NULL);

    cleanup_iptables();
    cleanup_cgroup();

    free(g_ctx.custom_hosts);
    g_ctx.custom_hosts = NULL;
    free(g_ctx.custom_resolvconf);
    g_ctx.custom_resolvconf = NULL;

    free(g_ctx.bypass_str);
    g_ctx.bypass_str = NULL;
    free(g_ctx.bypass_rules);
    g_ctx.bypass_rules = NULL;
    g_ctx.bypass_count = 0;

    for (int i = 0; i < g_ctx.env_count; i++) {
        free(g_ctx.env_vars[i]);
    }
    free(g_ctx.env_vars);
    g_ctx.env_vars = NULL;
    g_ctx.env_count = 0;
    g_ctx.env_capacity = 0;

    for (int i = 0; i < g_ctx.mount_count; i++) {
        free(g_ctx.mounts[i].src);
        free(g_ctx.mounts[i].dest);
    }
    free(g_ctx.mounts);
    g_ctx.mounts = NULL;
    g_ctx.mount_count = 0;
    g_ctx.mount_capacity = 0;

    if (s_target_argv) {
        for (int i = 0; i < s_target_argc; i++) free(s_target_argv[i]);
        free(s_target_argv);
        s_target_argv = NULL;
        s_target_argc = 0;
    }
}

static int bind_mount_safe_file(const char *path, const char *dest, const char *label) {
    // Open inside the newly unshared mount namespace as the real user so the fd's
    // vfsmount belongs to the current mount namespace and mount() is TOCTOU-free.
    int fd = open_safe_mount_file(path, label, NULL);
    if (fd < 0) return -1;

    char fd_path[64];
    snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", fd);
    int rc = mount(fd_path, dest, NULL, MS_BIND, NULL);
    int saved_errno = errno;
    close(fd);
    if (rc < 0) {
        fprintf(stderr, "Failed to bind mount custom %s file to %s: %s\n", label, dest, strerror(saved_errno));
        return -1;
    }
    return 0;
}

static void log_dry_run_plan(bool is_attaching, char **target_argv, int target_argc) {
    if (g_ctx.has_custom_hosts) {
        log_debug("Would bind mount %s -> /etc/hosts", g_ctx.custom_hosts ? g_ctx.custom_hosts : "(fd)");
    }
    if (g_ctx.has_custom_resolvconf) {
        log_debug("Would bind mount %s -> /etc/resolv.conf", g_ctx.custom_resolvconf ? g_ctx.custom_resolvconf : "(fd)");
    }
    for (int i = 0; i < g_ctx.mount_count; i++) {
        log_debug("Would bind mount %s -> %s", g_ctx.mounts[i].src, g_ctx.mounts[i].dest);
    }
    if (g_ctx.run_as_user[0] != '\0') {
        log_debug("Would run as user: %s", g_ctx.run_as_user);
    }
    for (int i = 0; i < g_ctx.env_count; i++) {
        log_debug("Would set env: %s", g_ctx.env_vars[i]);
    }
    if (is_attaching) {
        log_debug("Would monitor PID %d", g_ctx.target_pid);
    } else if (target_argv && target_argc > 0) {
        char cmdline[1024];
        size_t pos = 0;
        cmdline[0] = '\0';
        for (int i = 0; i < target_argc && pos < sizeof(cmdline) - 1; i++) {
            int n = snprintf(cmdline + pos, sizeof(cmdline) - pos, "%s%s", i > 0 ? " " : "", target_argv[i]);
            if (n < 0 || (size_t)n >= sizeof(cmdline) - pos) break;
            pos += (size_t)n;
        }
        log_debug("Would execute: %s", cmdline);
    }
}

int main(int argc, char *argv[]) {
    if (argc < 1 || !argv || !argv[0]) {
        fprintf(stderr, "Error: Invalid argument list\n");
        return 1;
    }

    init_context(&g_ctx);
    atexit(cleanup);

    bool contiguous = true;
    for (int i = 0; i < argc - 1; i++) {
        if ((uintptr_t)(argv[i] + strlen(argv[i]) + 1) != (uintptr_t)argv[i + 1]) {
            contiguous = false;
            break;
        }
    }

    size_t argv_len = 0;
    if (contiguous) {
        for (int i = 0; i < argc; i++) {
            argv_len += strlen(argv[i]) + 1;
        }
    } else {
        argv_len = strlen(argv[0]) + 1;
    }

    enum ParseResult pr = parse_args(&g_ctx, argc, argv);
    if (pr == PARSE_EXIT) return 0;
    if (pr != PARSE_OK) return 1;

    if (parse_bypass_rules(&g_ctx) != 0) return 1;

    int target_argc = argc - optind;
    char **target_argv = NULL;
    if (target_argc > 0) {
        target_argv = malloc((size_t)(target_argc + 1) * sizeof(char *));
        if (!target_argv) {
            perror("malloc failed");
            return 1;
        }
        s_target_argv = target_argv;
        s_target_argc = 0;
        for (int i = 0; i < target_argc; i++) {
            target_argv[i] = strdup(argv[optind + i]);
            if (!target_argv[i]) {
                perror("strdup failed");
                return 1;
            }
            s_target_argc = i + 1;
        }
        target_argv[target_argc] = NULL;
    }

    if (target_argc > 0) {
        char new_title[256];
        snprintf(new_title, sizeof(new_title), "cproxy: %s", target_argv[0]);
        prctl(PR_SET_NAME, "cproxy", 0, 0, 0);

        size_t new_len = strlen(new_title);
        if (argv_len > 0) {
            size_t copy_len = new_len < argv_len - 1 ? new_len : argv_len - 1;
            memcpy(argv[0], new_title, copy_len);
            argv[0][copy_len] = '\0';

            if (argv_len > copy_len + 1) {
                memset(argv[0] + copy_len + 1, 0, argv_len - copy_len - 1);
            }
        }
    } else {
        prctl(PR_SET_NAME, "cproxy-attach", 0, 0, 0);
    }

    if (!g_ctx.dry_run && geteuid() != 0) {
        log_error("cproxy must be run as root (use sudo)");
        return 1;
    }

    if (check_dependencies() != 0) return 1;

    if (init_cgroup_support() != 0) return 1;

    if (g_ctx.clean_stale) {
        do_clean_stale();
        return 0;
    }

    bool is_attaching = g_ctx.is_attaching;
    if (is_attaching && check_process_ownership(g_ctx.target_pid) != 0) {
        g_ctx.target_pid = 0;
        return 1;
    }

    if (g_ctx.verbose) {
        const char *mode_str = (g_ctx.mode == MODE_REDIRECT) ? "redirect" :
                               (g_ctx.mode == MODE_TPROXY ? "tproxy" :
                               (g_ctx.mode == MODE_TRACE ? "trace" : "direct"));
        log_info("Detected Cgroup v%d mode", g_ctx.is_v2 ? 2 : 1);
        if (g_ctx.mode == MODE_DIRECT) {
            log_info("Mode: direct (no proxy)");
        } else {
            log_info("Mode: %s, Port: %d (DNS: %d)", mode_str, g_ctx.port, g_ctx.dns_port);
        }
        if (g_ctx.ipv4_only)
            log_info("Network: IPv4 only");
        else if (g_ctx.ipv6_only)
            log_info("Network: IPv6 only");
        else if (g_ctx.mode == MODE_REDIRECT)
            log_info("Network: IPv4 only (IPv6 dropped to prevent leaks)");
        else
            log_info("Network: Dual-stack (IPv4 + IPv6)");
        if (g_ctx.mode == MODE_REDIRECT)
            log_info("Redirect DNS: %s", g_ctx.redirect_dns ? "on" : "off");
        if (g_ctx.bypass_str) log_info("Bypass: %s", g_ctx.bypass_str);
        if (g_ctx.override_dns[0])
            log_info("Override DNS: %s", g_ctx.override_dns);
    }

    if (is_attaching) {
        log_warn("You are attaching to an existing process (PID: %d).", g_ctx.target_pid);
        if (g_ctx.mode != MODE_DIRECT) {
            log_warn("Due to Linux kernel limitations, already established connections and listening sockets WILL NOT be proxied.");
            log_warn("Only NEW connections created after this point will be routed through the proxy.");
        }
    }

    if (!g_ctx.has_override_dns && g_ctx.mode == MODE_TPROXY) {
        log_warn("No --override-dns provided. DNS queries to local stub resolvers (e.g., 127.0.0.53) will bypass the proxy and LEAK.");
    }

    if (g_ctx.dry_run) {
        pid_t dry_pid = is_attaching ? g_ctx.target_pid : getpid();
        g_ctx.target_pid = dry_pid;
        if (setup_cgroup(dry_pid) != 0 || setup_iptables(dry_pid) != 0) {
            return 1;
        }
        log_dry_run_plan(is_attaching, target_argv, target_argc);
        return 0;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sig_handler;
    sa.sa_flags = 0; // Disable SA_RESTART so waitpid/poll can be interrupted by signals
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGQUIT, &sa, NULL);

    sigset_t mask, oldmask;
    if (is_attaching) {
        sigaction(SIGINT, &sa, NULL);
    } else {
        sigemptyset(&mask);
        sigaddset(&mask, SIGINT);
        sigprocmask(SIG_BLOCK, &mask, &oldmask);
    }

    int pipefd[2] = {-1, -1};
    pid_t child_pid = 0;

    if (!is_attaching) {
        if (create_cloexec_pipe(pipefd) == -1) {
            perror("pipe failed");
            return 1;
        }
        child_pid = fork();
        if (child_pid < 0) {
            perror("fork failed");
            close(pipefd[0]);
            close(pipefd[1]);
            return 1;
        }
        if (child_pid == 0) {
            sigprocmask(SIG_SETMASK, &oldmask, NULL);
            close(pipefd[1]);
            char sync_buf;
            ssize_t nread;
            while ((nread = read(pipefd[0], &sync_buf, 1)) == -1 && errno == EINTR);
            if (nread <= 0)
                _exit(1);
            close(pipefd[0]);

            bool has_mounts = (g_ctx.has_custom_hosts || g_ctx.has_custom_resolvconf || g_ctx.mount_count > 0);
            if (has_mounts) {
                if (unshare(CLONE_NEWNS) != 0) {
                    perror("unshare(CLONE_NEWNS) failed");
                    _exit(1);
                }

                if (mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
                    perror("mount MS_PRIVATE failed");
                    _exit(1);
                }

                if (g_ctx.has_custom_hosts) {
                    if (bind_mount_safe_file(g_ctx.custom_hosts, "/etc/hosts", "hosts") != 0) {
                        _exit(1);
                    }
                }
                if (g_ctx.has_custom_resolvconf) {
                    if (bind_mount_safe_file(g_ctx.custom_resolvconf, "/etc/resolv.conf", "resolv.conf") != 0) {
                        _exit(1);
                    }
                }
                for (int i = 0; i < g_ctx.mount_count; i++) {
                    if (mount(g_ctx.mounts[i].src, g_ctx.mounts[i].dest, NULL, MS_BIND, NULL) < 0) {
                        fprintf(stderr, "Failed to bind mount %s to %s: %s\n",
                                g_ctx.mounts[i].src, g_ctx.mounts[i].dest, strerror(errno));
                        _exit(1);
                    }
                }
            }

            drop_privileges();

            // Prevent privilege escalation via setuid binaries inside an attacker-controlled
            // mount namespace when cproxy itself was invoked as a setuid binary.
            if (g_ctx.invoked_as_setuid && has_mounts) {
                if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
                    perror("prctl(PR_SET_NO_NEW_PRIVS) failed");
                    _exit(1);
                }
            }

            char env_str[64];
            if (g_ctx.mode == MODE_DIRECT) {
                snprintf(env_str, sizeof(env_str), "cproxy/direct");
            } else {
                snprintf(env_str, sizeof(env_str), "cproxy/%d", g_ctx.port);
            }
            setenv("CPROXY_ENV", env_str, 1);

            for (int i = 0; i < g_ctx.env_count; i++) {
                putenv(g_ctx.env_vars[i]);
            }

            if (!target_argv || !target_argv[0]) {
                _exit(127);
            }
            execvp(target_argv[0], target_argv);
            int err = errno;
            perror("execvp failed");
            _exit(err == ENOENT ? 127 : 126);
        }

        struct sigaction sa_ign;
        memset(&sa_ign, 0, sizeof(sa_ign));
        sa_ign.sa_handler = SIG_IGN;
        sigaction(SIGINT, &sa_ign, NULL);
        sigprocmask(SIG_SETMASK, &oldmask, NULL);

        close(pipefd[0]);
    }

    pid_t process_to_proxy = is_attaching ? g_ctx.target_pid : child_pid;
    g_ctx.target_pid = process_to_proxy; // Ensure cleanup knows which PID to use

    if (setup_cgroup(process_to_proxy) != 0 || setup_iptables(process_to_proxy) != 0) {
        if (!is_attaching) {
            close(pipefd[1]);
            if (child_pid > 0) {
                int status;
                kill(child_pid, SIGKILL);
                while (waitpid(child_pid, &status, 0) == -1 && errno == EINTR);
            }
        }
        return 1;
    }

    if (is_attaching) {
        if (g_ctx.mode == MODE_DIRECT) {
            printf("Monitoring PID %d in direct mode. Press Ctrl+C to stop...\n", g_ctx.target_pid);
        } else {
            printf("Proxying PID %d. Press Ctrl+C to stop...\n", g_ctx.target_pid);
        }
        fflush(stdout);
        wait_for_process(g_ctx.target_pid);
        return g_keep_running ? 0 : 130;
    } else {
        ssize_t nwritten;
        while ((nwritten = write(pipefd[1], "A", 1)) == -1 && errno == EINTR);
        if (nwritten != 1) perror("Sync failed");
        close(pipefd[1]);

        int status = 0;
        bool child_reaped = false;
        while (g_keep_running) {
            pid_t r = waitpid(child_pid, &status, 0);
            if (r == child_pid) {
                child_reaped = true;
                break;
            }
            if (r == -1 && errno != EINTR) break;
        }

        if (!g_keep_running && !child_reaped) {
            kill(child_pid, SIGTERM);
            int wait_attempts = 30; // 3 seconds
            while (wait_attempts-- > 0) {
                pid_t r = waitpid(child_pid, &status, WNOHANG);
                if (r == child_pid) {
                    child_reaped = true;
                    break;
                }
                if (r == -1 && errno != EINTR) break;
                usleep(100000);
            }
            if (!child_reaped) {
                log_warn("Child process did not exit after SIGTERM, sending SIGKILL...");
                kill(child_pid, SIGKILL);
                pid_t r;
                while ((r = waitpid(child_pid, &status, 0)) == -1 && errno == EINTR);
                if (r == child_pid) child_reaped = true;
            }
            kill_cgroup_processes();
        }

        int wait_timeout = 50; // 5s
        while (g_keep_running && !is_cgroup_empty() && wait_timeout-- > 0) {
            usleep(100000);
        }
        if (!is_cgroup_empty()) {
            kill_cgroup_processes();
        }

        if (!child_reaped) {
            return g_keep_running ? 1 : 143;
        }
        return WIFEXITED(status) ? WEXITSTATUS(status) : (WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1);
    }
}
