#ifndef CPROXY_H
#define CPROXY_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <time.h>
#include <pwd.h>
#include <grp.h>
#include <signal.h>
#include <getopt.h>
#include <errno.h>
#include <stdbool.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/prctl.h>

#define CPROXY_VERSION "1.4.0"
#define TPROXY_MARK_OFFSET 0x43500000U
#define TPROXY_LEGACY_MARK_OFFSET 10000U
#define MAX_LINUX_PID 4194304
#define CMD_MAX_ARGS 64
#define MAX_BYPASS_RULES 1024

enum Mode { MODE_REDIRECT, MODE_TPROXY, MODE_TRACE, MODE_DIRECT };
enum ParseResult { PARSE_OK = 0, PARSE_EXIT = 1, PARSE_ERR = -1 };

enum {
    LOOPBACK_NS_V4 = 1U << 0,
    LOOPBACK_NS_V6 = 1U << 1,
};

enum {
    RES_V4_RD       = 1U << 0,
    RES_V6_RD       = 1U << 1,
    RES_V4_BLK      = 1U << 2,
    RES_V6_BLK      = 1U << 3,
    RES_V4_TP       = 1U << 4,
    RES_V6_TP       = 1U << 5,
    RES_V4_TP_ROUTE = 1U << 6,
    RES_V6_TP_ROUTE = 1U << 7,
    RES_V4_DNS      = 1U << 8,
    RES_V6_DNS      = 1U << 9,
    RES_V4_TR       = 1U << 10,
    RES_V6_TR       = 1U << 11,
};

#if defined(__GNUC__) || defined(__clang__)
#define PRINTF_FORMAT(fmt_idx, args_idx) __attribute__((format(printf, fmt_idx, args_idx)))
#define SENTINEL_ATTR __attribute__((sentinel))
#else
#define PRINTF_FORMAT(fmt_idx, args_idx)
#define SENTINEL_ATTR
#endif

typedef struct {
    char *src;
    char *dest;
} CustomMount;

typedef struct {
    char addr[64];
    bool is_v6;
} BypassRule;

typedef struct {
    const char *argv[CMD_MAX_ARGS];
    int argc;
    bool overflow;
} CmdBuf;

typedef struct {
    int port;
    int dns_port;
    bool redirect_dns;
    enum Mode mode;
    char override_dns[64];
    char *bypass_str;
    BypassRule *bypass_rules;
    int bypass_count;
    pid_t instance_pid;
    pid_t target_pid;
    int target_pidfd;
    bool is_attaching;
    bool verbose;
    bool dry_run;
    bool is_v2;
    bool invoked_as_setuid;
    char cg_base[PATH_MAX];
    char cgroup_path[PATH_MAX];
    char orig_cgroup_path[PATH_MAX];
    bool has_override_dns;
    bool cgroup_created;
    bool clean_stale;
    char *custom_hosts;
    bool has_custom_hosts;
    char *custom_resolvconf;
    bool has_custom_resolvconf;
    char run_as_user[64];
    char **env_vars;
    int env_count;
    int env_capacity;
    CustomMount *mounts;
    int mount_count;
    int mount_capacity;
    bool ipv4_only;
    bool ipv6_only;
    // Bitmask of iptables/routing resources created for precise cleanup
    uint32_t created_resources;
} Context;

extern Context g_ctx;
extern volatile sig_atomic_t g_keep_running;
extern volatile sig_atomic_t g_term_sig;

// Logging
typedef enum {
    LOG_LEVEL_DEBUG,
    LOG_LEVEL_INFO,
    LOG_LEVEL_WARN,
    LOG_LEVEL_ERROR
} LogLevel;

void log_msg(LogLevel level, const char *fmt, ...) PRINTF_FORMAT(2, 3);
#define log_debug(...) log_msg(LOG_LEVEL_DEBUG, __VA_ARGS__)
#define log_info(...)  log_msg(LOG_LEVEL_INFO, __VA_ARGS__)
#define log_warn(...)  log_msg(LOG_LEVEL_WARN, __VA_ARGS__)
#define log_error(...) log_msg(LOG_LEVEL_ERROR, __VA_ARGS__)

// Command runner (argv-based, no shell splitting)
void cmd_init(CmdBuf *cmd, const char *prog);
void cmd_add(CmdBuf *cmd, const char *arg);
void cmd_add2(CmdBuf *cmd, const char *arg1, const char *arg2);
int cmd_run(const CmdBuf *cmd, bool silent);
int cmd_run_args(bool silent, const char *prog, ...) SENTINEL_ATTR;
int cmd_probe(const CmdBuf *cmd);
FILE *cmd_popen(const CmdBuf *cmd, pid_t *pid_out);
void cmd_pclose(FILE *fp, pid_t pid);
int cmd_parse_iptables_rule(char *buf, const char **tokens, int max_tokens);

// Util
double get_time_ms(void);
int create_cloexec_pipe(int fd[2]);
int open_safe_mount_file(const char *path, const char *label, char **resolved_out);
int parse_strict_long(const char *str, long min_val, long max_val, long *out);
uint32_t get_cgroup_v1_classid(pid_t pid);
int is_valid_ipv4(const char *ip);
int is_valid_ipv6(const char *ip);
bool is_loopback_ip(const char *ip);
unsigned int get_loopback_nameserver_families(void);
int is_valid_bypass_str(const char *str);
int is_pid_alive(pid_t pid);
int parse_bypass_rules(Context *ctx);
int has_ipv6_kernel(void);
int has_iptables(void);
int has_ip6tables(void);
int has_ip_cmd(void);
int check_dependencies(void);

// Cgroup
int init_cgroup_support(void);
int create_cgroup(pid_t pid);
int attach_pid_to_cgroup(pid_t pid);
int is_cgroup_empty(void);
void signal_cgroup_processes(int sig, pid_t exclude_pid);
void kill_cgroup_processes(void);
void cleanup_cgroup(void);
void cleanup_stale_cgroups(void);

// Iptables
int setup_iptables(void);
void cleanup_iptables(void);
void cleanup_stale_iptables(void);

// Process / Args
enum ParseResult parse_args(Context *ctx, int argc, char *argv[]);
int wait_for_process(pid_t pid);
void drop_privileges(void);
int check_process_ownership(pid_t pid);
int verify_attached_process_ownership(pid_t pid);

#endif
