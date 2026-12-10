#include "cproxy.h"

void log_msg(LogLevel level, const char *fmt, ...) {
    if (level == LOG_LEVEL_DEBUG && !g_ctx.verbose && !g_ctx.dry_run) return;

    const char *prefix;
    switch (level) {
        case LOG_LEVEL_DEBUG: prefix = "[DEBUG] "; break;
        case LOG_LEVEL_INFO:  prefix = "[INFO]  "; break;
        case LOG_LEVEL_WARN:  prefix = "[WARN]  "; break;
        case LOG_LEVEL_ERROR: prefix = "[ERROR] "; break;
        default:              prefix = "[LOG]   "; break;
    }

    FILE *out = (level == LOG_LEVEL_ERROR || level == LOG_LEVEL_WARN) ? stderr : stdout;
    fprintf(out, "%s", prefix);
    va_list args;
    va_start(args, fmt);
    vfprintf(out, fmt, args);
    va_end(args);
    fprintf(out, "\n");
    fflush(out);
}

double get_time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

int create_cloexec_pipe(int fd[2]) {
    if (pipe2(fd, O_CLOEXEC) == 0) {
        return 0;
    }
    if (errno == ENOSYS) {
        if (pipe(fd) != 0) return -1;
        if (fcntl(fd[0], F_SETFD, FD_CLOEXEC) != 0 || fcntl(fd[1], F_SETFD, FD_CLOEXEC) != 0) {
            int saved = errno;
            close(fd[0]);
            close(fd[1]);
            errno = saved;
            return -1;
        }
        return 0;
    }
    return -1;
}

static bool is_allowed_mount_file_stat(const struct stat *st) {
    if (S_ISREG(st->st_mode)) {
        return true;
    }
    if (S_ISCHR(st->st_mode)) {
        struct stat null_st;
        if (stat("/dev/null", &null_st) == 0 &&
            st->st_dev == null_st.st_dev &&
            st->st_rdev == null_st.st_rdev) {
            return true;
        }
    }
    return false;
}

// Safely open a user-supplied file for bind-mounting (/etc/hosts, /etc/resolv.conf).
// Temporarily drops effective UID/GID so permission checks use the real caller,
// uses O_NONBLOCK to avoid hanging on FIFOs, and verifies the inode is a regular file or /dev/null.
// Returns open fd (>= 0) on success, or -1 on error.
int open_safe_mount_file(const char *path, const char *label, char **resolved_out) {
    uid_t orig_euid = geteuid();
    gid_t orig_egid = getegid();
    bool dropped_eff = false;

    if (getuid() != orig_euid || getgid() != orig_egid) {
        if (setegid(getgid()) != 0 || seteuid(getuid()) != 0) {
            fprintf(stderr, "Error: Failed to drop effective privileges while checking %s file\n", label);
            return -1;
        }
        dropped_eff = true;
    }

    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    int open_errno = errno;
    char *resolved = (fd >= 0 && resolved_out) ? realpath(path, NULL) : NULL;

    if (dropped_eff) {
        if (seteuid(orig_euid) != 0 || setegid(orig_egid) != 0) {
            if (fd >= 0) close(fd);
            free(resolved);
            fprintf(stderr, "Error: Failed to restore effective privileges\n");
            return -1;
        }
    }

    if (fd < 0) {
        fprintf(stderr, "Error: Invalid or inaccessible %s file '%s': %s\n", label, path, strerror(open_errno));
        free(resolved);
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !is_allowed_mount_file_stat(&st)) {
        close(fd);
        free(resolved);
        fprintf(stderr, "Error: %s file must be a regular file or /dev/null: %s\n", label, path);
        return -1;
    }

    if (resolved_out) {
        if (!resolved) {
            resolved = strdup(path);
            if (!resolved) {
                close(fd);
                perror("strdup failed");
                return -1;
            }
        }
        free(*resolved_out);
        *resolved_out = resolved;
    }

    return fd;
}

int parse_strict_long(const char *str, long min_val, long max_val, long *out) {
    if (!str || *str == '\0') return -1;
    // Reject leading whitespace or explicit '+' sign
    if (str[0] == '-') {
        if (min_val >= 0 || str[1] < '0' || str[1] > '9') return -1;
    } else if (str[0] < '0' || str[0] > '9') {
        return -1;
    }

    errno = 0;
    char *endptr = NULL;
    long val = strtol(str, &endptr, 10);
    if (errno != 0 || !endptr || *endptr != '\0') return -1;
    if (val < min_val || val > max_val) return -1;
    if (out) *out = val;
    return 0;
}

uint32_t get_cgroup_v1_classid(pid_t pid) {
    uint32_t p = (uint32_t)pid;
    return (((p >> 16) + 1U) << 16) | (p & 0xFFFFU);
}

int is_valid_ipv4(const char *ip) {
    if (!ip) return 0;
    struct in_addr addr;
    return inet_pton(AF_INET, ip, &addr) == 1;
}

int is_valid_ipv6(const char *ip) {
    if (!ip) return 0;
    struct in6_addr addr;
    return inet_pton(AF_INET6, ip, &addr) == 1;
}

int is_pid_alive(pid_t pid) {
    if (pid <= 0) return 0;
    if (kill(pid, 0) != 0) {
        return (errno != ESRCH);
    }
    // Process exists, but check if it's already a terminated zombie (State 'Z' or 'X')
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return (errno != ENOENT);
    }
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n > 0) {
        buf[n] = '\0';
        char *last_paren = strrchr(buf, ')');
        if (last_paren && *(last_paren + 1) == ' ') {
            char state = *(last_paren + 2);
            if (state == 'Z' || state == 'X') {
                return 0; // Terminated zombie or dead
            }
        }
    }
    return 1;
}

// Parse and canonicalize a single bypass token (IPv4/IPv6 with optional /CIDR).
// Returns: 1 if valid non-empty rule (writes *out if non-NULL), 0 if empty token, -1 if invalid.
static int parse_single_bypass_token(const char *raw_token, BypassRule *out) {
    while (*raw_token == ' ' || *raw_token == '\t') raw_token++;
    size_t len = strlen(raw_token);
    while (len > 0 && (raw_token[len - 1] == ' ' || raw_token[len - 1] == '\t')) {
        len--;
    }
    if (len == 0) return 0;
    if (len >= 128) return -1;

    char part[128];
    memcpy(part, raw_token, len);
    part[len] = '\0';

    char *slash = strchr(part, '/');
    const char *prefix_str = NULL;
    if (slash) {
        *slash = '\0';
        prefix_str = slash + 1;
    }

    struct in_addr v4;
    struct in6_addr v6;
    char canon_ip[INET6_ADDRSTRLEN];
    bool is_v6 = false;
    long max_mask = 32;

    if (inet_pton(AF_INET, part, &v4) == 1) {
        if (!inet_ntop(AF_INET, &v4, canon_ip, sizeof(canon_ip))) return -1;
        is_v6 = false;
        max_mask = 32;
    } else if (inet_pton(AF_INET6, part, &v6) == 1) {
        if (!inet_ntop(AF_INET6, &v6, canon_ip, sizeof(canon_ip))) return -1;
        is_v6 = true;
        max_mask = 128;
    } else {
        return -1;
    }

    long mask = -1;
    if (prefix_str) {
        if (parse_strict_long(prefix_str, 0, max_mask, &mask) != 0) {
            return -1;
        }
    }

    if (out) {
        if (prefix_str) {
            snprintf(out->addr, sizeof(out->addr), "%s/%ld", canon_ip, mask);
        } else {
            snprintf(out->addr, sizeof(out->addr), "%s", canon_ip);
        }
        out->is_v6 = is_v6;
    }
    return 1;
}

int is_valid_bypass_str(const char *str) {
    if (!str || str[0] == '\0') return 1;
    char *copy = strdup(str);
    if (!copy) return 0;

    int valid = 1;
    char *saveptr = NULL;
    char *token = strtok_r(copy, ",", &saveptr);
    while (token != NULL) {
        if (parse_single_bypass_token(token, NULL) < 0) {
            valid = 0;
            break;
        }
        token = strtok_r(NULL, ",", &saveptr);
    }
    free(copy);
    return valid;
}

int parse_bypass_rules(Context *ctx) {
    if (!ctx->bypass_str || ctx->bypass_str[0] == '\0') return 0;

    char *copy = strdup(ctx->bypass_str);
    if (!copy) return -1;

    BypassRule *rules = NULL;
    int count = 0;
    int capacity = 0;

    char *saveptr = NULL;
    char *token = strtok_r(copy, ",", &saveptr);
    while (token != NULL) {
        BypassRule rule;
        int rc = parse_single_bypass_token(token, &rule);
        if (rc < 0) {
            free(rules);
            free(copy);
            log_error("Failed to parse bypass token: %s", token);
            return -1;
        }
        if (rc > 0) {
            if (count >= capacity) {
                int new_cap = (capacity == 0) ? 8 : capacity * 2;
                BypassRule *tmp = realloc(rules, (size_t)new_cap * sizeof(BypassRule));
                if (!tmp) {
                    free(rules);
                    free(copy);
                    perror("realloc failed");
                    return -1;
                }
                rules = tmp;
                capacity = new_cap;
            }
            rules[count++] = rule;
        }
        token = strtok_r(NULL, ",", &saveptr);
    }
    free(copy);

    ctx->bypass_rules = rules;
    ctx->bypass_count = count;
    return 0;
}

static int probe_tool(const char *prog, const char *arg) {
    CmdBuf cmd;
    cmd_init(&cmd, prog);
    cmd_add(&cmd, arg);
    return (cmd_probe(&cmd) == 0) ? 1 : 0;
}

int has_ipv6_kernel(void) {
    static int cache = -1;
    if (cache == -1) {
        cache = (access("/proc/net/if_inet6", F_OK) == 0) ? 1 : 0;
    }
    return cache;
}

int has_iptables(void) {
    static int cache = -1;
    if (g_ctx.dry_run) return 1;
    if (cache == -1) {
        cache = probe_tool("iptables", "--version");
    }
    return cache;
}

int has_ip6tables(void) {
    static int cache = -1;
    if (g_ctx.dry_run) return 1;
    if (cache == -1) {
        if (!has_ipv6_kernel()) {
            cache = 0;
        } else {
            cache = probe_tool("ip6tables", "--version");
        }
    }
    return cache;
}

int has_ip_cmd(void) {
    static int cache = -1;
    if (g_ctx.dry_run) return 1;
    if (cache == -1) {
        cache = probe_tool("ip", "-V");
    }
    return cache;
}

int check_dependencies(void) {
    if (g_ctx.dry_run) return 0;

    if (g_ctx.clean_stale) {
        if (!has_iptables() && !has_ip6tables()) {
            log_warn("Neither 'iptables' nor 'ip6tables' found; only cgroups will be cleaned.");
        }
        if (!has_ip_cmd()) {
            log_warn("'ip' command not found; stale policy routing rules will not be cleaned.");
        }
        return 0;
    }

    if (g_ctx.mode == MODE_DIRECT && !g_ctx.ipv4_only && !g_ctx.ipv6_only && !g_ctx.has_override_dns) {
        return 0;
    }

    bool need_v4_required = (!g_ctx.ipv6_only) && (
        g_ctx.mode == MODE_REDIRECT ||
        g_ctx.mode == MODE_TPROXY ||
        g_ctx.mode == MODE_TRACE ||
        (g_ctx.has_override_dns && is_valid_ipv4(g_ctx.override_dns))
    );

    if (need_v4_required && !has_iptables()) {
        log_error("'iptables' command not found. Please install it.");
        return -1;
    }

    if (g_ctx.ipv6_only && !has_iptables()) {
        log_warn("'iptables' not found. IPv4 traffic cannot be blocked and may leak.");
    }

    if (g_ctx.mode == MODE_TPROXY && !has_ip_cmd()) {
        log_error("'ip' command not found. Please install iproute2 for tproxy mode.");
        return -1;
    }

    if (g_ctx.ipv6_only) {
        if (!has_ipv6_kernel()) {
            log_error("IPv6 support requested (--ipv6-only) but IPv6 is disabled in the kernel.");
            return -1;
        }
        if (!has_ip6tables()) {
            log_error("'ip6tables' command not found, but --ipv6-only was requested.");
            return -1;
        }
    } else if (has_ipv6_kernel() && !has_ip6tables()) {
        if (g_ctx.ipv4_only || g_ctx.mode == MODE_REDIRECT) {
            log_warn("'ip6tables' not found. IPv6 traffic cannot be blocked and may leak.");
        } else {
            log_warn("'ip6tables' not found. IPv6 support will be disabled.");
        }
    }

    return 0;
}
