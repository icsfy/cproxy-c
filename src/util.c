#include "cproxy.h"

void log_msg(LogLevel level, const char *fmt, ...) {
    if (!fmt) return;
    if (level == LOG_LEVEL_DEBUG && !g_ctx.verbose && !g_ctx.dry_run) return;

    const char *prefix;
    switch (level) {
        case LOG_LEVEL_DEBUG: prefix = "[DEBUG] "; break;
        case LOG_LEVEL_INFO:  prefix = "[INFO]  "; break;
        case LOG_LEVEL_WARN:  prefix = "[WARN]  "; break;
        case LOG_LEVEL_ERROR: prefix = "[ERROR] "; break;
        default:              prefix = "[LOG]   "; break;
    }

    // Keep wrapped command stdout clean during normal/verbose execution while
    // allowing --dry-run and --clean informational output on stdout.
    bool to_stderr = (level == LOG_LEVEL_ERROR || level == LOG_LEVEL_WARN) ||
                     (!g_ctx.dry_run && !g_ctx.clean_stale);
    FILE *out = to_stderr ? stderr : stdout;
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
            S_ISCHR(null_st.st_mode) &&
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
        if (setegid(getgid()) != 0) {
            fprintf(stderr, "Error: Failed to drop effective group privileges while checking %s file\n", label);
            return -1;
        }
        if (seteuid(getuid()) != 0) {
            if (setegid(orig_egid) != 0) {
                fprintf(stderr, "Error: Failed to restore effective group privileges\n");
            }
            fprintf(stderr, "Error: Failed to drop effective user privileges while checking %s file\n", label);
            return -1;
        }
        dropped_eff = true;
    }

    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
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

bool is_loopback_ip(const char *ip) {
    if (!ip) return false;
    struct in_addr v4;
    if (inet_pton(AF_INET, ip, &v4) == 1) {
        return (ntohl(v4.s_addr) & 0xFF000000U) == 0x7F000000U;
    }
    struct in6_addr v6;
    if (inet_pton(AF_INET6, ip, &v6) == 1) {
        return IN6_IS_ADDR_LOOPBACK(&v6) != 0;
    }
    return false;
}

unsigned int get_loopback_nameserver_families(void) {
    FILE *f = fopen("/etc/resolv.conf", "r");
    if (!f) return 0;
    unsigned int families = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "nameserver", 10) != 0) continue;
        p += 10;
        if (*p != ' ' && *p != '\t') continue;
        while (*p == ' ' || *p == '\t') p++;
        char ip[64];
        size_t i = 0;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != '#' && *p != ';' && i < sizeof(ip) - 1) {
            ip[i++] = *p++;
        }
        ip[i] = '\0';
        if (is_loopback_ip(ip)) {
            if (is_valid_ipv4(ip)) {
                families |= LOOPBACK_NS_V4;
            } else if (is_valid_ipv6(ip)) {
                families |= LOOPBACK_NS_V6;
            }
            if (families == (LOOPBACK_NS_V4 | LOOPBACK_NS_V6)) {
                break;
            }
        }
    }
    fclose(f);
    return families;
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
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf) - 1)) == -1 && errno == EINTR);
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

static int parse_bypass_list(const char *str, BypassRule **rules_out, int *count_out, bool emit_errors) {
    if (rules_out) *rules_out = NULL;
    if (count_out) *count_out = 0;
    if (!str || str[0] == '\0') return 0;

    char *copy = strdup(str);
    if (!copy) {
        if (emit_errors) perror("strdup failed");
        return -1;
    }

    BypassRule *rules = NULL;
    int count = 0;
    int capacity = 0;

    char *saveptr = NULL;
    char *token = strtok_r(copy, ",", &saveptr);
    while (token != NULL) {
        BypassRule rule;
        int rc = parse_single_bypass_token(token, rules_out ? &rule : NULL);
        if (rc < 0) {
            if (emit_errors) log_error("Failed to parse bypass token: %s", token);
            free(rules);
            free(copy);
            return -1;
        }
        if (rc > 0) {
            if (count >= MAX_BYPASS_RULES) {
                if (emit_errors) log_error("Too many --bypass rules (maximum %d)", MAX_BYPASS_RULES);
                free(rules);
                free(copy);
                return -1;
            }
            if (rules_out) {
                if (count >= capacity) {
                    int new_cap = (capacity == 0) ? 8 : capacity * 2;
                    BypassRule *tmp = realloc(rules, (size_t)new_cap * sizeof(BypassRule));
                    if (!tmp) {
                        if (emit_errors) perror("realloc failed");
                        free(rules);
                        free(copy);
                        return -1;
                    }
                    rules = tmp;
                    capacity = new_cap;
                }
                rules[count] = rule;
            }
            count++;
        }
        token = strtok_r(NULL, ",", &saveptr);
    }
    free(copy);

    if (rules_out) *rules_out = rules;
    if (count_out) *count_out = count;
    return 0;
}

int is_valid_bypass_str(const char *str) {
    return parse_bypass_list(str, NULL, NULL, false) == 0 ? 1 : 0;
}

int parse_bypass_rules(Context *ctx) {
    return parse_bypass_list(ctx->bypass_str, &ctx->bypass_rules, &ctx->bypass_count, true);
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

    bool need_v6_required = g_ctx.ipv6_only ||
                            (g_ctx.has_override_dns && is_valid_ipv6(g_ctx.override_dns));

    if (need_v6_required) {
        if (!has_ipv6_kernel()) {
            log_error("IPv6 support required (%s) but IPv6 is disabled in the kernel.",
                      g_ctx.ipv6_only ? "--ipv6-only" : "--override-dns");
            return -1;
        }
        if (!has_ip6tables()) {
            log_error("'ip6tables' command not found, but IPv6 support is required (%s).",
                      g_ctx.ipv6_only ? "--ipv6-only" : "--override-dns");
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
