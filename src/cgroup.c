#include "cproxy.h"
#include <dirent.h>

static int write_cg_file(const char *name, const char *fmt, ...) PRINTF_FORMAT(2, 3);

static int write_cg_file(const char *name, const char *fmt, ...) {
    char path[PATH_MAX + 64];
    snprintf(path, sizeof(path), "%s/%s", g_ctx.cgroup_path, name);

    FILE *f = fopen(path, "w");
    if (!f) return -1;

    va_list args;
    va_start(args, fmt);
    int res = vfprintf(f, fmt, args);
    va_end(args);
    int close_res = fclose(f);
    return (res < 0 || close_res != 0) ? -1 : 0;
}

static FILE *open_cgroup_procs(const char *cgroup_path, const char *mode) {
    char path[PATH_MAX + 64];
    snprintf(path, sizeof(path), "%s/cgroup.procs", cgroup_path);
    FILE *f = fopen(path, mode);
    if (!f) {
        snprintf(path, sizeof(path), "%s/tasks", cgroup_path);
        f = fopen(path, mode);
    }
    return f;
}

static int add_pid_to_cgroup(pid_t pid, const char *path) {
    char file[PATH_MAX + 64];
    snprintf(file, sizeof(file), "%s/cgroup.procs", path);
    int fd = open(file, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(file, sizeof(file), "%s/tasks", path);
        fd = open(file, O_WRONLY | O_CLOEXEC);
    }
    if (fd < 0) return -1;

    char buf[32];
    int len = snprintf(buf, sizeof(buf), "%d\n", pid);
    ssize_t written;
    while ((written = write(fd, buf, (size_t)len)) == -1 && errno == EINTR);
    int saved_errno = (written == len) ? 0 : (errno != 0 ? errno : EIO);
    int close_res = close(fd);
    if (saved_errno != 0) {
        errno = saved_errno;
        return -1;
    }
    return (close_res == 0) ? 0 : -1;
}

static int read_cgroup_pids(const char *cgroup_path, pid_t **pids_out) {
    *pids_out = NULL;
    FILE *f = open_cgroup_procs(cgroup_path, "r");
    if (!f) return 0;

    pid_t *pids = NULL;
    int count = 0;
    int capacity = 0;
    char buf[32];
    while (fgets(buf, sizeof(buf), f)) {
        pid_t pid = (pid_t)strtol(buf, NULL, 10);
        if (pid > 0) {
            if (count >= capacity) {
                int new_cap = (capacity == 0) ? 16 : capacity * 2;
                pid_t *temp = realloc(pids, (size_t)new_cap * sizeof(pid_t));
                if (!temp) {
                    perror("realloc failed");
                    break;
                }
                pids = temp;
                capacity = new_cap;
            }
            pids[count++] = pid;
        }
    }
    fclose(f);
    *pids_out = pids;
    return count;
}

static void move_pids_to_parent(const char *cgroup_path, const char *parent_path) {
    pid_t *pids = NULL;
    int count = read_cgroup_pids(cgroup_path, &pids);
    for (int i = 0; i < count; i++) {
        add_pid_to_cgroup(pids[i], parent_path);
    }
    free(pids);
}

static bool controller_list_has(const char *controllers, size_t len, const char *target) {
    size_t target_len = strlen(target);
    const char *p = controllers;
    const char *end = controllers + len;
    while (p < end) {
        const char *comma = memchr(p, ',', (size_t)(end - p));
        size_t tok_len = comma ? (size_t)(comma - p) : (size_t)(end - p);
        if (tok_len == target_len && memcmp(p, target, target_len) == 0) {
            return true;
        }
        if (!comma) break;
        p = comma + 1;
    }
    return false;
}

// Read relative cgroup path from /proc/<pid>/cgroup (or /proc/self/cgroup if pid == 0).
static void get_pid_cgroup_path(pid_t pid, char *buf, size_t len, bool is_v2) {
    buf[0] = '\0';
    char proc_path[64];
    if (pid > 0) {
        snprintf(proc_path, sizeof(proc_path), "/proc/%d/cgroup", pid);
    } else {
        snprintf(proc_path, sizeof(proc_path), "/proc/self/cgroup");
    }

    FILE *f = fopen(proc_path, "r");
    if (!f) return;

    char line[4096];
    while (fgets(line, sizeof(line), f)) {
        // v2: 0::/path
        // v1: 1:net_cls:/path  or  1:net_cls,net_prio:/path
        char *c1 = strchr(line, ':');
        if (!c1) continue;
        char *c2 = strchr(c1 + 1, ':');
        if (!c2) continue;

        bool match = false;
        if (is_v2) {
            match = (c2 == c1 + 1);
        } else {
            match = controller_list_has(c1 + 1, (size_t)(c2 - (c1 + 1)), "net_cls");
        }

        if (match) {
            char *p = c2 + 1;
            char *nl = strchr(p, '\n');
            if (nl) *nl = '\0';
            if (strcmp(p, "/") == 0) {
                buf[0] = '\0';
            } else {
                snprintf(buf, len, "%s", p);
            }
            break;
        }
    }
    fclose(f);
}

int init_cgroup_support(void) {
    struct stat st;
    if (stat("/sys/fs/cgroup/cgroup.controllers", &st) == 0) {
        g_ctx.is_v2 = true;
        snprintf(g_ctx.cg_base, sizeof(g_ctx.cg_base), "/sys/fs/cgroup");
    } else {
        g_ctx.is_v2 = false;
        if (stat("/sys/fs/cgroup/net_cls", &st) == 0) {
            snprintf(g_ctx.cg_base, sizeof(g_ctx.cg_base), "/sys/fs/cgroup/net_cls");
        } else if (stat("/sys/fs/cgroup/net_cls,net_prio", &st) == 0) {
            snprintf(g_ctx.cg_base, sizeof(g_ctx.cg_base), "/sys/fs/cgroup/net_cls,net_prio");
        } else {
            snprintf(g_ctx.cg_base, sizeof(g_ctx.cg_base), "/sys/fs/cgroup/net_cls");
            if (!g_ctx.dry_run) {
                log_error("Cgroup v1 net_cls controller not found at %s", g_ctx.cg_base);
                return -1;
            }
        }
    }
    return 0;
}

int create_cgroup(pid_t pid) {
    char rel_path[PATH_MAX] = "";
    if (g_ctx.is_attaching) {
        // Create the proxy cgroup inside the target process's own cgroup so
        // it stays within its systemd slice/service and restores cleanly on exit.
        get_pid_cgroup_path(pid, rel_path, sizeof(rel_path), g_ctx.is_v2);
    } else if (g_ctx.is_v2) {
        get_pid_cgroup_path(0, rel_path, sizeof(rel_path), true);
    }

    const char *rp = rel_path;
    if (rp[0] == '/' && rp[1] == '\0') rp = "";

    if (g_ctx.is_attaching) {
        if (snprintf(g_ctx.orig_cgroup_path, sizeof(g_ctx.orig_cgroup_path), "%s%s", g_ctx.cg_base, rp) >= (int)sizeof(g_ctx.orig_cgroup_path)) {
            log_error("Original cgroup path too long");
            return -1;
        }
    } else {
        g_ctx.orig_cgroup_path[0] = '\0';
    }

    if (snprintf(g_ctx.cgroup_path, sizeof(g_ctx.cgroup_path), "%s%s/cproxy-%d",
                 g_ctx.cg_base, rp, g_ctx.instance_pid) >= (int)sizeof(g_ctx.cgroup_path)) {
        log_error("Cgroup path too long");
        return -1;
    }

    if (g_ctx.verbose || g_ctx.dry_run) {
        log_debug("Creating cgroup: %s", g_ctx.cgroup_path);
    }

    if (g_ctx.dry_run) {
        g_ctx.cgroup_created = true;
        return 0;
    }

    if (mkdir(g_ctx.cgroup_path, 0755) != 0 && errno != EEXIST) {
        perror("mkdir cgroup failed");
        return -1;
    }
    g_ctx.cgroup_created = true;

    if (!g_ctx.is_v2) {
        // Configure classid before any PID is attached so sockets are tagged immediately.
        uint32_t classid = get_cgroup_v1_classid(g_ctx.instance_pid);
        if (write_cg_file("net_cls.classid", "0x%08x\n", classid) != 0) {
            log_error("Failed to set net_cls.classid (refusing to continue with unproxied traffic)");
            return -1;
        }
    }

    return 0;
}

int attach_pid_to_cgroup(pid_t pid) {
    if (g_ctx.dry_run) return 0;
    if (add_pid_to_cgroup(pid, g_ctx.cgroup_path) != 0) {
        perror("Failed to add PID to cgroup");
        return -1;
    }
    return 0;
}

int is_cgroup_empty(void) {
    if (!g_ctx.cgroup_created || g_ctx.cgroup_path[0] == '\0') return 1;
    FILE *f = open_cgroup_procs(g_ctx.cgroup_path, "r");
    if (!f) return 1;

    char buf[32];
    int empty = 1;
    while (fgets(buf, sizeof(buf), f)) {
        pid_t pid = (pid_t)strtol(buf, NULL, 10);
        if (pid > 0 && is_pid_alive(pid)) {
            empty = 0;
            break;
        }
    }
    fclose(f);
    return empty;
}

static void signal_cgroup_processes_at(const char *cg_path, int sig, pid_t exclude_pid) {
    pid_t *pids = NULL;
    int count = read_cgroup_pids(cg_path, &pids);
    for (int i = 0; i < count; i++) {
        if (pids[i] != exclude_pid && is_pid_alive(pids[i])) {
            kill(pids[i], sig);
        }
    }
    free(pids);
}

static void kill_cgroup_processes_at(const char *cg_path) {
    // 1. Try atomic cgroup.kill (cgroup v2 on Linux 5.14+)
    char kill_file[PATH_MAX + 64];
    snprintf(kill_file, sizeof(kill_file), "%s/cgroup.kill", cg_path);
    FILE *f = fopen(kill_file, "w");
    if (f) {
        int write_res = fprintf(f, "1\n");
        int close_res = fclose(f);
        if (write_res >= 0 && close_res == 0) {
            return;
        }
    }

    // 2. Fallback: sweep cgroup.procs / tasks and kill all remaining processes
    signal_cgroup_processes_at(cg_path, SIGKILL, 0);
}

void signal_cgroup_processes(int sig, pid_t exclude_pid) {
    if (!g_ctx.cgroup_created || g_ctx.cgroup_path[0] == '\0') return;
    if (g_ctx.dry_run) return;
    signal_cgroup_processes_at(g_ctx.cgroup_path, sig, exclude_pid);
}

void kill_cgroup_processes(void) {
    if (!g_ctx.cgroup_created || g_ctx.cgroup_path[0] == '\0') return;
    if (g_ctx.dry_run) return;
    kill_cgroup_processes_at(g_ctx.cgroup_path);
}

void cleanup_cgroup(void) {
    if (!g_ctx.cgroup_created || g_ctx.cgroup_path[0] == '\0') return;

    if (g_ctx.dry_run) {
        log_debug("Removing cgroup: %s", g_ctx.cgroup_path);
        g_ctx.cgroup_created = false;
        return;
    }

    // Move remaining processes back to original cgroup (attach mode) or parent cgroup
    char parent_path[PATH_MAX];
    const char *restore_path = NULL;
    if (g_ctx.orig_cgroup_path[0] != '\0') {
        restore_path = g_ctx.orig_cgroup_path;
    } else {
        snprintf(parent_path, sizeof(parent_path), "%s", g_ctx.cgroup_path);
        char *last_slash = strrchr(parent_path, '/');
        if (last_slash) {
            *last_slash = '\0';
            restore_path = parent_path;
        }
    }

    int rc = -1;
    int saved_errno = 0;
    for (int attempt = 0; attempt <= 10; attempt++) {
        if (restore_path) {
            move_pids_to_parent(g_ctx.cgroup_path, restore_path);
        }
        rc = rmdir(g_ctx.cgroup_path);
        if (rc == 0) break;
        saved_errno = errno;
        if (saved_errno == ENOENT) {
            rc = 0;
            break;
        }
        if (saved_errno != EBUSY) break;
        if (attempt < 10) usleep(20000);
    }
    if (rc != 0 && g_ctx.verbose) {
        log_warn("rmdir '%s' failed: %s", g_ctx.cgroup_path, strerror(saved_errno));
    }
    g_ctx.cgroup_created = false;
}

static void cleanup_stale_cgroups_recursive(const char *base_path, int depth) {
    if (depth > 16) return; // Prevent too deep recursion or loops

    DIR *dir = opendir(base_path);
    if (!dir) return;

    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        if (entry->d_type != DT_DIR && entry->d_type != DT_UNKNOWN) {
            continue;
        }

        char *path = NULL;
        if (asprintf(&path, "%s/%s", base_path, entry->d_name) == -1) {
            continue;
        }

        if (entry->d_type == DT_UNKNOWN) {
            struct stat st;
            if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
                free(path);
                continue;
            }
        }

        // Depth-first traversal so nested cproxy-* cgroups are cleaned before parents
        cleanup_stale_cgroups_recursive(path, depth + 1);

        if (strncmp(entry->d_name, "cproxy-", 7) == 0) {
            long parsed_pid = 0;
            if (parse_strict_long(entry->d_name + 7, 1, MAX_LINUX_PID, &parsed_pid) != 0) {
                free(path);
                continue;
            }
            if (!is_pid_alive((pid_t)parsed_pid)) {
                if (g_ctx.dry_run) {
                    log_info("[DRY-RUN] Would remove stale cgroup: %s", path);
                    free(path);
                    continue;
                }

                // Prefer migrating processes back to parent (safe for crashed attach-mode daemons)
                // before falling back to killing stuck orphans.
                int rc = -1;
                for (int attempt = 0; attempt < 5; attempt++) {
                    move_pids_to_parent(path, base_path);
                    rc = rmdir(path);
                    if (rc == 0 || errno == ENOENT) {
                        rc = 0;
                        break;
                    }
                    if (errno != EBUSY) break;
                    usleep(20000);
                }

                if (rc != 0) {
                    kill_cgroup_processes_at(path);
                    usleep(30000);
                    move_pids_to_parent(path, base_path);
                    rc = rmdir(path);
                    if (rc != 0 && errno == ENOENT) rc = 0;
                }

                if (rc == 0) {
                    log_info("Removed stale cgroup: %s", path);
                } else {
                    log_warn("Failed to remove stale cgroup '%s': %s", path, strerror(errno));
                }
            }
        }
        free(path);
    }
    closedir(dir);
}

void cleanup_stale_cgroups(void) {
    if (g_ctx.cg_base[0] != '\0') {
        cleanup_stale_cgroups_recursive(g_ctx.cg_base, 0);
    }
}
