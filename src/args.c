#include "cproxy.h"

static void print_help(const char *prog) {
    printf("Usage: %s [options] [--] <command...>\n", prog);
    printf("Options:\n");
    printf("  -p, --port <port>         Proxy port (default: 1080)\n");
    printf("  -l, --dns-port <port>     DNS proxy port (default: same as --port)\n");
    printf("  -m, --mode <mode>         Mode: redirect (default), tproxy, trace, direct\n");
    printf("  -n, --no-proxy            Do not proxy traffic (alias for --mode direct)\n");
    printf("  -4, --ipv4-only           Enable IPv4 only (drop IPv6 to prevent leaks)\n");
    printf("  -6, --ipv6-only           Enable IPv6 only (drop IPv4 to prevent leaks)\n");
    printf("  -d, --redirect-dns        Redirect DNS in redirect mode\n");
    printf("  -o, --override-dns <ip>   Override DNS IP (DNAT/TProxy)\n");
    printf("  -b, --bypass <ips>        Comma-separated list of IPs/CIDRs to bypass\n");
    printf("  -i, --pid <pid>           Attach to an existing process\n");
    printf("  -H, --hosts <file>        Bind mount a custom file over /etc/hosts\n");
    printf("  -R, --resolvconf <file>   Bind mount a custom file over /etc/resolv.conf\n");
    printf("  -M, --mount <src:dst>     Bind mount a generic file or directory\n");
    printf("  -u, --user <username>     Run target process as a specific user\n");
    printf("  -e, --env <KEY=VALUE>     Inject an environment variable into the process\n");
    printf("  -V, --verbose             Show detailed debug information\n");
    printf("  -D, --dry-run             Show planned actions without executing them\n");
    printf("  -C, --clean               Cleanup stale iptables rules and cgroups\n");
    printf("  -h, --help                Show this help message\n");
    printf("  -v, --version             Show version information\n");
}

static int append_env_var(Context *ctx, const char *val) {
    if (ctx->env_count >= ctx->env_capacity) {
        int new_cap = (ctx->env_capacity == 0) ? 16 : ctx->env_capacity * 2;
        char **tmp = realloc(ctx->env_vars, (size_t)new_cap * sizeof(char *));
        if (!tmp) {
            perror("realloc failed");
            return -1;
        }
        ctx->env_vars = tmp;
        ctx->env_capacity = new_cap;
    }
    char *copy = strdup(val);
    if (!copy) {
        perror("strdup failed");
        return -1;
    }
    ctx->env_vars[ctx->env_count++] = copy;
    return 0;
}

static int append_mount(Context *ctx, char *src, char *dest) {
    if (ctx->mount_count >= ctx->mount_capacity) {
        int new_cap = (ctx->mount_capacity == 0) ? 8 : ctx->mount_capacity * 2;
        CustomMount *tmp = realloc(ctx->mounts, (size_t)new_cap * sizeof(CustomMount));
        if (!tmp) {
            perror("realloc failed");
            return -1;
        }
        ctx->mounts = tmp;
        ctx->mount_capacity = new_cap;
    }
    ctx->mounts[ctx->mount_count].src = src;
    ctx->mounts[ctx->mount_count].dest = dest;
    ctx->mount_count++;
    return 0;
}

enum ParseResult parse_args(Context *ctx, int argc, char *argv[]) {
    const char *mode_str = "redirect";
    bool port_explicit = false;
    bool dns_port_explicit = false;
    struct option long_options[] = {
        {"port", required_argument, 0, 'p'},
        {"dns-port", required_argument, 0, 'l'},
        {"redirect-dns", no_argument, 0, 'd'},
        {"mode", required_argument, 0, 'm'},
        {"no-proxy", no_argument, 0, 'n'},
        {"override-dns", required_argument, 0, 'o'},
        {"pid", required_argument, 0, 'i'},
        {"bypass", required_argument, 0, 'b'},
        {"verbose", no_argument, 0, 'V'},
        {"dry-run", no_argument, 0, 'D'},
        {"clean", no_argument, 0, 'C'},
        {"hosts", required_argument, 0, 'H'},
        {"resolvconf", required_argument, 0, 'R'},
        {"mount", required_argument, 0, 'M'},
        {"user", required_argument, 0, 'u'},
        {"env", required_argument, 0, 'e'},
        {"ipv4-only", no_argument, 0, '4'},
        {"ipv4", no_argument, 0, '4'},
        {"ipv6-only", no_argument, 0, '6'},
        {"ipv6", no_argument, 0, '6'},
        {"help", no_argument, 0, 'h'},
        {"version", no_argument, 0, 'v'},
        {0, 0, 0, 0}
    };

    int opt;
    int option_index = 0;
    // Leading '+' enforces POSIX mode: stop option parsing at the first non-option
    // argument so target command flags are never consumed by cproxy.
    while ((opt = getopt_long(argc, argv, "+p:l:dm:no:i:b:H:R:M:u:e:VDChv46", long_options, &option_index)) != -1) {
        switch (opt) {
            case '4': ctx->ipv4_only = true; break;
            case '6': ctx->ipv6_only = true; break;
            case 'n': mode_str = "direct"; break;
            case 'v':
                printf("cproxy version %s\n", CPROXY_VERSION);
                return PARSE_EXIT;
            case 'h':
                print_help(argv[0]);
                return PARSE_EXIT;
            case 'p': {
                long p;
                if (parse_strict_long(optarg, 1, 65535, &p) != 0) {
                    fprintf(stderr, "Error: Invalid port: %s\n", optarg);
                    return PARSE_ERR;
                }
                ctx->port = (int)p;
                port_explicit = true;
                break;
            }
            case 'l': {
                long p;
                if (parse_strict_long(optarg, 1, 65535, &p) != 0) {
                    fprintf(stderr, "Error: Invalid DNS port: %s\n", optarg);
                    return PARSE_ERR;
                }
                ctx->dns_port = (int)p;
                dns_port_explicit = true;
                break;
            }
            case 'd': ctx->redirect_dns = true; break;
            case 'm': mode_str = optarg; break;
            case 'V': ctx->verbose = true; break;
            case 'D': ctx->dry_run = true; break;
            case 'C': ctx->clean_stale = true; break;
            case 'H': {
                int fd = open_safe_mount_file(optarg, "hosts", &ctx->custom_hosts);
                if (fd < 0) return PARSE_ERR;
                close(fd);
                ctx->has_custom_hosts = true;
                break;
            }
            case 'R': {
                int fd = open_safe_mount_file(optarg, "resolvconf", &ctx->custom_resolvconf);
                if (fd < 0) return PARSE_ERR;
                close(fd);
                ctx->has_custom_resolvconf = true;
                break;
            }
            case 'M': {
                if (getuid() != 0) {
                    fprintf(stderr, "Error: --mount requires real root privileges and cannot be used as non-root or in setuid mode.\n");
                    return PARSE_ERR;
                }
                if (strlen(optarg) >= PATH_MAX * 2 + 2) {
                    fprintf(stderr, "Error: --mount argument too long\n");
                    return PARSE_ERR;
                }
                const char *colon = strchr(optarg, ':');
                if (!colon || colon == optarg || *(colon + 1) == '\0') {
                    fprintf(stderr, "Error: Invalid mount format. Expected <src>:<dest>\n");
                    return PARSE_ERR;
                }

                size_t src_len = (size_t)(colon - optarg);
                char *raw_src = malloc(src_len + 1);
                if (!raw_src) {
                    perror("malloc failed");
                    return PARSE_ERR;
                }
                memcpy(raw_src, optarg, src_len);
                raw_src[src_len] = '\0';
                const char *raw_dest = colon + 1;

                char *res_src = realpath(raw_src, NULL);
                if (!res_src) {
                    fprintf(stderr, "Error: Invalid or inaccessible mount source: %s\n", raw_src);
                    free(raw_src);
                    return PARSE_ERR;
                }
                free(raw_src);

                char *res_dest = realpath(raw_dest, NULL);
                if (!res_dest) {
                    fprintf(stderr, "Error: Invalid or inaccessible mount destination: %s\n", raw_dest);
                    free(res_src);
                    return PARSE_ERR;
                }

                struct stat st_src, st_dest;
                if (stat(res_src, &st_src) != 0 || stat(res_dest, &st_dest) != 0) {
                    fprintf(stderr, "Error: Failed to stat mount paths '%s' -> '%s': %s\n",
                            res_src, res_dest, strerror(errno));
                    free(res_src);
                    free(res_dest);
                    return PARSE_ERR;
                }
                if (S_ISDIR(st_src.st_mode) != S_ISDIR(st_dest.st_mode)) {
                    fprintf(stderr, "Error: Mount type mismatch (cannot bind mount %s '%s' onto %s '%s')\n",
                            S_ISDIR(st_src.st_mode) ? "directory" : "non-directory", res_src,
                            S_ISDIR(st_dest.st_mode) ? "directory" : "non-directory", res_dest);
                    free(res_src);
                    free(res_dest);
                    return PARSE_ERR;
                }

                if (append_mount(ctx, res_src, res_dest) != 0) {
                    free(res_src);
                    free(res_dest);
                    return PARSE_ERR;
                }
                break;
            }
            case 'u':
                if (getuid() != 0) {
                    fprintf(stderr, "Error: --user requires real root privileges and cannot be used as non-root or in setuid mode.\n");
                    return PARSE_ERR;
                }
                if (optarg[0] == '\0') {
                    fprintf(stderr, "Error: Username cannot be empty\n");
                    return PARSE_ERR;
                }
                if (strlen(optarg) >= sizeof(ctx->run_as_user)) {
                    fprintf(stderr, "Error: Username too long: %s\n", optarg);
                    return PARSE_ERR;
                }
                snprintf(ctx->run_as_user, sizeof(ctx->run_as_user), "%s", optarg);
                break;
            case 'e': {
                const char *eq = strchr(optarg, '=');
                if (!eq || eq == optarg) {
                    fprintf(stderr, "Error: Invalid --env format '%s'. Expected KEY=VALUE\n", optarg);
                    return PARSE_ERR;
                }
                if (append_env_var(ctx, optarg) != 0) {
                    return PARSE_ERR;
                }
                break;
            }
            case 'o':
                if (is_valid_ipv4(optarg) || is_valid_ipv6(optarg)) {
                    snprintf(ctx->override_dns, sizeof(ctx->override_dns), "%s", optarg);
                    ctx->has_override_dns = true;
                } else {
                    fprintf(stderr, "Error: Invalid IP address for --override-dns\n");
                    return PARSE_ERR;
                }
                break;
            case 'i': {
                long p;
                if (parse_strict_long(optarg, 1, MAX_LINUX_PID, &p) != 0) {
                    fprintf(stderr, "Error: Invalid PID: %s\n", optarg);
                    return PARSE_ERR;
                }
                ctx->target_pid = (pid_t)p;
                break;
            }
            case 'b':
                if (is_valid_bypass_str(optarg)) {
                    if (ctx->bypass_str) {
                        char *old = ctx->bypass_str;
                        if (asprintf(&ctx->bypass_str, "%s,%s", old, optarg) == -1) {
                            perror("asprintf failed");
                            ctx->bypass_str = old;
                            return PARSE_ERR;
                        }
                        free(old);
                    } else {
                        ctx->bypass_str = strdup(optarg);
                        if (!ctx->bypass_str) {
                            perror("strdup failed");
                            return PARSE_ERR;
                        }
                    }
                } else {
                    fprintf(stderr, "Error: Invalid --bypass string\n");
                    return PARSE_ERR;
                }
                break;
            default:
                return PARSE_ERR;
        }
    }

    if (strcmp(mode_str, "redirect") == 0) ctx->mode = MODE_REDIRECT;
    else if (strcmp(mode_str, "tproxy") == 0) ctx->mode = MODE_TPROXY;
    else if (strcmp(mode_str, "trace") == 0) ctx->mode = MODE_TRACE;
    else if (strcmp(mode_str, "direct") == 0 || strcmp(mode_str, "none") == 0 || strcmp(mode_str, "passthrough") == 0) ctx->mode = MODE_DIRECT;
    else {
        fprintf(stderr, "Unknown mode: %s\n", mode_str);
        return PARSE_ERR;
    }

    if (ctx->ipv4_only && ctx->ipv6_only) {
        fprintf(stderr, "Error: Cannot specify both -4/--ipv4-only and -6/--ipv6-only.\n");
        return PARSE_ERR;
    }

    if (ctx->ipv4_only && ctx->has_override_dns && is_valid_ipv6(ctx->override_dns)) {
        fprintf(stderr, "Error: --override-dns cannot be an IPv6 address when --ipv4-only is specified.\n");
        return PARSE_ERR;
    }

    if (ctx->ipv6_only && ctx->has_override_dns && is_valid_ipv4(ctx->override_dns)) {
        fprintf(stderr, "Error: --override-dns cannot be an IPv4 address when --ipv6-only is specified.\n");
        return PARSE_ERR;
    }

    if (ctx->mode == MODE_REDIRECT && !ctx->ipv6_only && ctx->has_override_dns && is_valid_ipv6(ctx->override_dns)) {
        fprintf(stderr, "Error: --override-dns cannot be an IPv6 address in IPv4 redirect mode (use -6/--ipv6-only).\n");
        return PARSE_ERR;
    }

    if (ctx->redirect_dns && ctx->has_override_dns) {
        fprintf(stderr, "Error: Cannot specify both --redirect-dns and --override-dns.\n");
        return PARSE_ERR;
    }

    if (ctx->redirect_dns && ctx->mode != MODE_REDIRECT) {
        fprintf(stderr, "Error: --redirect-dns is only supported in redirect mode.\n");
        return PARSE_ERR;
    }

    if (ctx->has_override_dns && ctx->mode == MODE_TRACE) {
        fprintf(stderr, "Error: --override-dns is not supported in trace mode.\n");
        return PARSE_ERR;
    }

    if (ctx->dns_port == 0) ctx->dns_port = ctx->port;

    if (ctx->clean_stale) {
        if (getuid() != 0) {
            fprintf(stderr, "Error: --clean requires real root privileges and cannot be used as non-root or in setuid mode.\n");
            return PARSE_ERR;
        }
        if (ctx->target_pid > 0 || optind < argc) {
            fprintf(stderr, "Error: --clean cannot be combined with --pid or a target command.\n");
            return PARSE_ERR;
        }
        return PARSE_OK;
    }

    if (ctx->target_pid == 0 && optind >= argc) {
        fprintf(stderr, "Error: No command specified and no --pid provided.\n");
        return PARSE_ERR;
    }

    if (ctx->target_pid > 0 && optind < argc) {
        fprintf(stderr, "Error: Cannot specify both --pid and a command to run.\n");
        return PARSE_ERR;
    }

    if ((ctx->has_custom_hosts || ctx->has_custom_resolvconf || ctx->mount_count > 0 ||
         ctx->env_count > 0 || ctx->run_as_user[0] != '\0') && ctx->target_pid > 0) {
        fprintf(stderr, "Error: --hosts, --resolvconf, --mount, --env, and --user cannot be used with --pid (already running processes).\n");
        return PARSE_ERR;
    }

    if (ctx->run_as_user[0] != '\0' && !getpwnam(ctx->run_as_user)) {
        fprintf(stderr, "Error: User '%s' not found.\n", ctx->run_as_user);
        return PARSE_ERR;
    }

    if (port_explicit && (ctx->mode == MODE_DIRECT || ctx->mode == MODE_TRACE)) {
        fprintf(stderr, "Warning: --port has no effect in %s mode.\n",
                ctx->mode == MODE_DIRECT ? "direct" : "trace");
    }

    if (dns_port_explicit &&
        (ctx->mode == MODE_DIRECT || ctx->mode == MODE_TRACE ||
         (ctx->mode == MODE_REDIRECT && !ctx->redirect_dns))) {
        fprintf(stderr, "Warning: --dns-port has no effect in this mode%s.\n",
                ctx->mode == MODE_REDIRECT ? " without --redirect-dns" : "");
    }

    ctx->is_attaching = (ctx->target_pid > 0);

    if (!ctx->bypass_str) {
        char *env_bypass = getenv("CPROXY_BYPASS");
        if (env_bypass && env_bypass[0] != '\0') {
            if (is_valid_bypass_str(env_bypass)) {
                ctx->bypass_str = strdup(env_bypass);
                if (!ctx->bypass_str) {
                    perror("strdup failed");
                    return PARSE_ERR;
                }
            } else {
                fprintf(stderr, "Warning: Invalid CPROXY_BYPASS environment variable '%s', ignoring.\n", env_bypass);
            }
        }
    }

    return PARSE_OK;
}
