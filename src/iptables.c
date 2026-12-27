#include "cproxy.h"

#define CHECK(x) do { if ((x) != 0) return -1; } while (0)

typedef struct {
    bool is_v2;
    char path[PATH_MAX];
    char classid_hex[16];
} CgroupMatch;

typedef struct {
    bool use_mark;
    const CgroupMatch *cg;
    const char *mark_hex;
} ParentMatch;

static uint32_t get_tproxy_mark(pid_t id) {
    return (uint32_t)id + TPROXY_MARK_OFFSET;
}

static bool parse_cproxy_mark_to_pid(unsigned long parsed_mark, pid_t *pid_out) {
    const unsigned long offsets[] = { TPROXY_MARK_OFFSET, TPROXY_LEGACY_MARK_OFFSET };
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        if (parsed_mark > offsets[i] &&
            parsed_mark - offsets[i] <= (unsigned long)MAX_LINUX_PID) {
            *pid_out = (pid_t)(parsed_mark - offsets[i]);
            return true;
        }
    }
    return false;
}

static void delete_stale_jumps_by_linenum(const char *parent_chain, const char *stale_chain,
                                          const char *table, const char *ipt_cmd);

static void get_chain_name(char *buf, size_t len, const char *prefix, pid_t pid, bool ipv6) {
    snprintf(buf, len, "CP%s_%s_%d", ipv6 ? "6" : "", prefix, pid);
}

static void init_cgroup_match(CgroupMatch *m, pid_t id) {
    m->is_v2 = g_ctx.is_v2;
    if (g_ctx.is_v2) {
        size_t base_len = strlen(g_ctx.cg_base);
        if (base_len > 0 && strncmp(g_ctx.cgroup_path, g_ctx.cg_base, base_len) == 0) {
            const char *p = g_ctx.cgroup_path + base_len;
            if (*p == '\0') p = "/";
            snprintf(m->path, sizeof(m->path), "%s", p);
        } else {
            snprintf(m->path, sizeof(m->path), "/cproxy-%d", id);
        }
        m->classid_hex[0] = '\0';
    } else {
        m->path[0] = '\0';
        snprintf(m->classid_hex, sizeof(m->classid_hex), "0x%08x", get_cgroup_v1_classid(id));
    }
}

static void cmd_add_parent_match(CmdBuf *cmd, const ParentMatch *pm) {
    if (!pm) return;
    if (pm->use_mark) {
        cmd_add2(cmd, "-m", "mark");
        cmd_add2(cmd, "--mark", pm->mark_hex);
    } else if (pm->cg) {
        cmd_add2(cmd, "-m", "cgroup");
        if (pm->cg->is_v2) {
            cmd_add2(cmd, "--path", pm->cg->path);
        } else {
            cmd_add2(cmd, "--cgroup", pm->cg->classid_hex);
        }
    }
}

static void ip_cmd_init(CmdBuf *cmd, int family) {
    cmd_init(cmd, "ip");
    if (family == AF_INET6) {
        cmd_add(cmd, "-6");
    }
}

static bool table_has_routes(int family, const char *table_dec, bool *has_cproxy_local, bool *has_foreign) {
    *has_cproxy_local = false;
    *has_foreign = false;

    CmdBuf show_route;
    ip_cmd_init(&show_route, family);
    cmd_add2(&show_route, "route", "show");
    cmd_add2(&show_route, "table", table_dec);

    pid_t route_pid = -1;
    FILE *rfp = cmd_popen(&show_route, &route_pid);
    if (!rfp) return false;

    char rline[1024];
    while (fgets(rline, sizeof(rline), rfp)) {
        if (rline[0] == '\n' || rline[0] == '\0') continue;
        if (strstr(rline, "local") && strstr(rline, "dev lo")) {
            *has_cproxy_local = true;
        } else {
            *has_foreign = true;
        }
    }
    cmd_pclose(rfp, route_pid);
    return true;
}

static int setup_tproxy_routing(uint32_t mark, int family) {
    bool is_ipv6 = (family == AF_INET6);
    const char *any_addr = is_ipv6 ? "::/0" : "0.0.0.0/0";
    char mark_hex[32], table_dec[32];
    snprintf(mark_hex, sizeof(mark_hex), "0x%x", mark);
    snprintf(table_dec, sizeof(table_dec), "%u", mark);

    if (!g_ctx.dry_run) {
        bool has_cproxy_local = false, has_foreign = false;
        table_has_routes(family, table_dec, &has_cproxy_local, &has_foreign);
        if (has_foreign) {
            log_error("Policy routing table %s already contains third-party routes; refusing to overwrite.", table_dec);
            return -1;
        }
    }

    log_debug("Setting up TProxy routing for %s (mark: %s)", is_ipv6 ? "IPv6" : "IPv4", mark_hex);

    g_ctx.created_resources |= is_ipv6 ? RES_V6_TP_ROUTE : RES_V4_TP_ROUTE;

    CmdBuf add_rule;
    ip_cmd_init(&add_rule, family);
    cmd_add2(&add_rule, "rule", "add");
    cmd_add2(&add_rule, "fwmark", mark_hex);
    cmd_add2(&add_rule, "table", table_dec);
    CHECK(cmd_run(&add_rule, false));

    CmdBuf add_route;
    ip_cmd_init(&add_route, family);
    cmd_add2(&add_route, "route", "replace");
    cmd_add2(&add_route, "local", any_addr);
    cmd_add2(&add_route, "dev", "lo");
    cmd_add2(&add_route, "table", table_dec);
    CHECK(cmd_run(&add_route, false));

    return 0;
}

static int cleanup_tproxy_routing(uint32_t mark, int family) {
    if (mark == 0) return 0;
    char mark_hex[32], table_dec[32];
    snprintf(mark_hex, sizeof(mark_hex), "0x%x", mark);
    snprintf(table_dec, sizeof(table_dec), "%u", mark);

    CmdBuf del_rule;
    ip_cmd_init(&del_rule, family);
    cmd_add2(&del_rule, "rule", "delete");
    cmd_add2(&del_rule, "fwmark", mark_hex);
    cmd_add2(&del_rule, "table", table_dec);
    int deleted = 0;
    if (!g_ctx.dry_run) {
        while (cmd_run(&del_rule, true) == 0) {
            deleted++;
        }
    } else {
        cmd_run(&del_rule, true);
    }

    CmdBuf flush_route;
    ip_cmd_init(&flush_route, family);
    cmd_add2(&flush_route, "route", "flush");
    cmd_add2(&flush_route, "table", table_dec);
    cmd_run(&flush_route, true);
    return deleted;
}

static void destroy_chain(const char *table, const char *chain, const char *parent,
                          const char *ipt_cmd, const ParentMatch *pm) {
    CmdBuf del;
    cmd_init(&del, ipt_cmd);
    cmd_add(&del, "-w");
    cmd_add2(&del, "-t", table);
    cmd_add2(&del, "-D", parent);
    cmd_add_parent_match(&del, pm);
    cmd_add2(&del, "-j", chain);

    if (!g_ctx.dry_run) {
        int deleted = 0;
        while (cmd_run(&del, true) == 0) {
            deleted++;
        }
        if (deleted == 0) {
            delete_stale_jumps_by_linenum(parent, chain, table, ipt_cmd);
        }
    } else {
        cmd_run(&del, true);
    }
    cmd_run_args(true, ipt_cmd, "-w", "-t", table, "-F", chain, NULL);
    cmd_run_args(true, ipt_cmd, "-w", "-t", table, "-X", chain, NULL);
}

static int create_chain(const char *table, const char *chain, const char *parent,
                        const char *ipt_cmd, const ParentMatch *pm) {
    // Fast path: chain name is keyed by our unique instance PID, so -N almost always succeeds
    // on the first try without spending extra fork/exec calls pre-deleting a nonexistent chain.
    if (cmd_run_args(true, ipt_cmd, "-w", "-t", table, "-N", chain, NULL) != 0) {
        destroy_chain(table, chain, parent, ipt_cmd, pm);
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", table, "-N", chain, NULL));
    }
    return 0;
}

static int link_chain(const char *table, const char *chain, const char *parent,
                      const char *ipt_cmd, const ParentMatch *pm) {
    CmdBuf ins;
    cmd_init(&ins, ipt_cmd);
    cmd_add(&ins, "-w");
    cmd_add2(&ins, "-t", table);
    cmd_add2(&ins, "-I", parent);
    cmd_add_parent_match(&ins, pm);
    cmd_add2(&ins, "-j", chain);
    CHECK(cmd_run(&ins, false));
    return 0;
}

static int apply_bypass_rules(const char *chain, const char *table, const char *ipt_cmd) {
    if (g_ctx.bypass_count == 0) return 0;

    bool is_ipv6 = (strcmp(ipt_cmd, "ip6tables") == 0);
    char batch[2048];
    size_t pos = 0;
    batch[0] = '\0';

    for (int i = 0; i < g_ctx.bypass_count; i++) {
        if (g_ctx.bypass_rules[i].is_v6 != is_ipv6) continue;

        const char *addr = g_ctx.bypass_rules[i].addr;
        size_t alen = strlen(addr);
        size_t needed = (pos > 0 ? 1 : 0) + alen;

        if (pos > 0 && pos + needed >= sizeof(batch)) {
            CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", table, "-A", chain,
                               "-d", batch, "-j", "RETURN", NULL));
            pos = 0;
            batch[0] = '\0';
        }

        if (pos > 0) {
            batch[pos++] = ',';
        }
        memcpy(batch + pos, addr, alen);
        pos += alen;
        batch[pos] = '\0';
    }

    if (pos > 0) {
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", table, "-A", chain,
                           "-d", batch, "-j", "RETURN", NULL));
    }
    return 0;
}

static int apply_block_family(int family, pid_t id, const CgroupMatch *cg) {
    bool is_ipv6 = (family == AF_INET6);
    const char *ipt_cmd = is_ipv6 ? "ip6tables" : "iptables";
    char blk[64];
    get_chain_name(blk, sizeof(blk), "BLK_OUT", id, is_ipv6);

    g_ctx.created_resources |= is_ipv6 ? RES_V6_BLK : RES_V4_BLK;

    ParentMatch pm = { .use_mark = false, .cg = cg, .mark_hex = NULL };
    CHECK(create_chain("raw", blk, "OUTPUT", ipt_cmd, &pm));
    CHECK(apply_bypass_rules(blk, "raw", ipt_cmd));
    CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "raw", "-A", blk, "-o", "lo", "-j", "RETURN", NULL));
    CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "raw", "-A", blk, "-j", "DROP", NULL));
    CHECK(link_chain("raw", blk, "OUTPUT", ipt_cmd, &pm));
    return 0;
}

static bool has_dns_override_for_family(int family) {
    if (!g_ctx.has_override_dns) return false;
    return (family == AF_INET6) ? is_valid_ipv6(g_ctx.override_dns) : is_valid_ipv4(g_ctx.override_dns);
}

static int apply_dns_override_for_family(int family, pid_t id, const CgroupMatch *cg) {
    if (!has_dns_override_for_family(family)) return 0;

    bool is_ipv6 = (family == AF_INET6);
    const char *ipt_cmd = is_ipv6 ? "ip6tables" : "iptables";
    char dns_chain[64];
    get_chain_name(dns_chain, sizeof(dns_chain), "TP_DNS", id, is_ipv6);

    g_ctx.created_resources |= is_ipv6 ? RES_V6_DNS : RES_V4_DNS;

    ParentMatch pm = { .use_mark = false, .cg = cg, .mark_hex = NULL };
    CHECK(create_chain("nat", dns_chain, "OUTPUT", ipt_cmd, &pm));
    CHECK(apply_bypass_rules(dns_chain, "nat", ipt_cmd));
    CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "nat", "-A", dns_chain,
                       "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", g_ctx.override_dns, NULL));
    CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "nat", "-A", dns_chain,
                       "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", g_ctx.override_dns, NULL));
    CHECK(link_chain("nat", dns_chain, "OUTPUT", ipt_cmd, &pm));
    return 0;
}

static int apply_redirect_rules_for_family(int family, pid_t id, const CgroupMatch *cg) {
    bool is_ipv6 = (family == AF_INET6);
    const char *ipt_cmd = is_ipv6 ? "ip6tables" : "iptables";
    char out[64], port_str[16], dns_port_str[16];
    get_chain_name(out, sizeof(out), "RD_OUT", id, is_ipv6);
    snprintf(port_str, sizeof(port_str), "%d", g_ctx.port);
    snprintf(dns_port_str, sizeof(dns_port_str), "%d", g_ctx.dns_port);

    g_ctx.created_resources |= is_ipv6 ? RES_V6_RD : RES_V4_RD;

    ParentMatch pm = { .use_mark = false, .cg = cg, .mark_hex = NULL };
    CHECK(create_chain("nat", out, "OUTPUT", ipt_cmd, &pm));
    CHECK(apply_bypass_rules(out, "nat", ipt_cmd));

    if (g_ctx.redirect_dns) {
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "nat", "-A", out,
                           "-p", "udp", "-o", "lo", "!", "--dport", "53", "-j", "RETURN", NULL));
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "nat", "-A", out,
                           "-p", "tcp", "-o", "lo", "!", "--dport", "53", "-j", "RETURN", NULL));
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "nat", "-A", out,
                           "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", dns_port_str, NULL));
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "nat", "-A", out,
                           "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", dns_port_str, NULL));
    } else {
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "nat", "-A", out,
                           "-p", "tcp", "-o", "lo", "-j", "RETURN", NULL));
    }
    CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "nat", "-A", out,
                       "-p", "tcp", "-j", "REDIRECT", "--to-ports", port_str, NULL));
    CHECK(link_chain("nat", out, "OUTPUT", ipt_cmd, &pm));
    return 0;
}

static int setup_redirect(pid_t pid, const CgroupMatch *cg) {
    // Install DNS override chain BEFORE RD_OUT so that RD_OUT (inserted with -I OUTPUT)
    // evaluates first: non-loopback TCP (including TCP DNS) is REDIRECTed to the proxy,
    // while UDP DNS (and loopback TCP DNS) falls through to DNAT override.
    if (g_ctx.has_override_dns) {
        if (!g_ctx.ipv6_only && has_iptables()) {
            CHECK(apply_dns_override_for_family(AF_INET, pid, cg));
        }
        if (g_ctx.ipv6_only && has_ip6tables()) {
            CHECK(apply_dns_override_for_family(AF_INET6, pid, cg));
        }
    }

    if (!g_ctx.ipv6_only) {
        CHECK(apply_redirect_rules_for_family(AF_INET, pid, cg));
    } else if (has_iptables()) {
        CHECK(apply_block_family(AF_INET, pid, cg));
    }

    if (g_ctx.ipv6_only) {
        if (!has_ip6tables()) {
            log_error("IPv6 support requested (--ipv6-only) but ip6tables not available.");
            return -1;
        }
        CHECK(apply_redirect_rules_for_family(AF_INET6, pid, cg));
    } else if (has_ip6tables()) {
        CHECK(apply_block_family(AF_INET6, pid, cg));
    }

    return 0;
}

static int apply_tproxy_rules_for_family(int family, pid_t id, const CgroupMatch *cg, uint32_t mark, const char *mark_hex) {
    bool is_ipv6 = (family == AF_INET6);
    const char *ipt_cmd = is_ipv6 ? "ip6tables" : "iptables";
    const char *lo_ip = is_ipv6 ? "::1" : "127.0.0.1";
    char pre[64], out[64], port_str[16], dns_port_str[16];
    get_chain_name(pre, sizeof(pre), "TP_PRE", id, is_ipv6);
    get_chain_name(out, sizeof(out), "TP_OUT", id, is_ipv6);
    snprintf(port_str, sizeof(port_str), "%d", g_ctx.port);
    snprintf(dns_port_str, sizeof(dns_port_str), "%d", g_ctx.dns_port);

    CHECK(setup_tproxy_routing(mark, family));

    g_ctx.created_resources |= is_ipv6 ? RES_V6_TP : RES_V4_TP;

    ParentMatch mark_pm = { .use_mark = true, .cg = NULL, .mark_hex = mark_hex };
    CHECK(create_chain("mangle", pre, "PREROUTING", ipt_cmd, &mark_pm));

    if (g_ctx.dns_port != g_ctx.port) {
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", pre,
                           "-p", "udp", "--dport", "53", "-j", "TPROXY", "--on-ip", lo_ip, "--on-port", dns_port_str, NULL));
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", pre,
                           "-p", "tcp", "--dport", "53", "-j", "TPROXY", "--on-ip", lo_ip, "--on-port", dns_port_str, NULL));
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", pre,
                           "-p", "udp", "!", "--dport", "53", "-j", "TPROXY", "--on-ip", lo_ip, "--on-port", port_str, NULL));
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", pre,
                           "-p", "tcp", "!", "--dport", "53", "-j", "TPROXY", "--on-ip", lo_ip, "--on-port", port_str, NULL));
    } else {
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", pre,
                           "-p", "udp", "-j", "TPROXY", "--on-ip", lo_ip, "--on-port", port_str, NULL));
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", pre,
                           "-p", "tcp", "-j", "TPROXY", "--on-ip", lo_ip, "--on-port", port_str, NULL));
    }
    CHECK(link_chain("mangle", pre, "PREROUTING", ipt_cmd, &mark_pm));

    ParentMatch cg_pm = { .use_mark = false, .cg = cg, .mark_hex = NULL };
    CHECK(create_chain("mangle", out, "OUTPUT", ipt_cmd, &cg_pm));
    CHECK(apply_bypass_rules(out, "mangle", ipt_cmd));

    if (has_dns_override_for_family(family)) {
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", out,
                           "-p", "tcp", "-o", "lo", "!", "--dport", "53", "-j", "RETURN", NULL));
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", out,
                           "-p", "udp", "-o", "lo", "!", "--dport", "53", "-j", "RETURN", NULL));
    } else {
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", out,
                           "-p", "tcp", "-o", "lo", "-j", "RETURN", NULL));
        CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", out,
                           "-p", "udp", "-o", "lo", "-j", "RETURN", NULL));
    }

    // Mark only outbound NEW flows in conntrack so inbound server replies remain unmarked,
    // copy only our own mark back onto skb->mark, and ACCEPT marked packets so outer nested
    // cproxy chains cannot overwrite an inner cproxy instance's mark.
    CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", out,
                       "-p", "tcp", "-m", "conntrack", "--ctstate", "NEW", "-j", "CONNMARK", "--set-mark", mark_hex, NULL));
    CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", out,
                       "-p", "udp", "-m", "conntrack", "--ctstate", "NEW", "-j", "CONNMARK", "--set-mark", mark_hex, NULL));
    CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", out,
                       "-p", "tcp", "-m", "connmark", "--mark", mark_hex, "-j", "MARK", "--set-mark", mark_hex, NULL));
    CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", out,
                       "-p", "udp", "-m", "connmark", "--mark", mark_hex, "-j", "MARK", "--set-mark", mark_hex, NULL));
    CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "mangle", "-A", out,
                       "-m", "mark", "--mark", mark_hex, "-j", "ACCEPT", NULL));
    CHECK(link_chain("mangle", out, "OUTPUT", ipt_cmd, &cg_pm));

    return 0;
}

static int setup_tproxy(pid_t pid, const CgroupMatch *cg) {
    uint32_t mark = get_tproxy_mark(pid);
    char mark_hex[32];
    snprintf(mark_hex, sizeof(mark_hex), "0x%x", mark);

    // Install DNS DNAT override before activating mangle OUTPUT marking so
    // loopback port 53 traffic is never marked before DNAT is ready.
    if (g_ctx.has_override_dns) {
        if (!g_ctx.ipv6_only && has_iptables()) {
            CHECK(apply_dns_override_for_family(AF_INET, pid, cg));
        }
        if (!g_ctx.ipv4_only && has_ip6tables()) {
            CHECK(apply_dns_override_for_family(AF_INET6, pid, cg));
        }
    }

    if (!g_ctx.ipv6_only) {
        CHECK(apply_tproxy_rules_for_family(AF_INET, pid, cg, mark, mark_hex));
    } else if (has_iptables()) {
        CHECK(apply_block_family(AF_INET, pid, cg));
    }

    if (!g_ctx.ipv4_only) {
        if (has_ip6tables()) {
            CHECK(apply_tproxy_rules_for_family(AF_INET6, pid, cg, mark, mark_hex));
        } else if (g_ctx.ipv6_only) {
            log_error("IPv6 support requested (--ipv6-only) but ip6tables not available.");
            return -1;
        }
    } else if (has_ip6tables()) {
        CHECK(apply_block_family(AF_INET6, pid, cg));
    }

    return 0;
}

static int apply_trace_rules_for_family(int family, pid_t id, const CgroupMatch *cg) {
    bool is_ipv6 = (family == AF_INET6);
    const char *ipt_cmd = is_ipv6 ? "ip6tables" : "iptables";
    char out[64];
    get_chain_name(out, sizeof(out), "TR_OUT", id, is_ipv6);

    g_ctx.created_resources |= is_ipv6 ? RES_V6_TR : RES_V4_TR;

    ParentMatch pm = { .use_mark = false, .cg = cg, .mark_hex = NULL };
    CHECK(create_chain("raw", out, "OUTPUT", ipt_cmd, &pm));
    CHECK(apply_bypass_rules(out, "raw", ipt_cmd));
    CHECK(cmd_run_args(false, ipt_cmd, "-w", "-t", "raw", "-A", out,
                       "-j", "LOG", "--log-prefix", "cproxy: ", NULL));
    CHECK(link_chain("raw", out, "OUTPUT", ipt_cmd, &pm));
    return 0;
}

static int setup_trace(pid_t id, const CgroupMatch *cg) {
    if (!g_ctx.ipv6_only) {
        if (has_iptables()) {
            CHECK(apply_trace_rules_for_family(AF_INET, id, cg));
        }
    } else if (has_iptables()) {
        CHECK(apply_block_family(AF_INET, id, cg));
    }

    if (!g_ctx.ipv4_only) {
        if (has_ip6tables()) {
            CHECK(apply_trace_rules_for_family(AF_INET6, id, cg));
        } else if (g_ctx.ipv6_only) {
            log_error("IPv6 support requested (--ipv6-only) but ip6tables not available.");
            return -1;
        }
    } else if (has_ip6tables()) {
        CHECK(apply_block_family(AF_INET6, id, cg));
    }
    return 0;
}

static int setup_direct(pid_t id, const CgroupMatch *cg) {
    if (g_ctx.ipv4_only && has_ip6tables()) {
        CHECK(apply_block_family(AF_INET6, id, cg));
    } else if (g_ctx.ipv6_only) {
        if (!has_ip6tables()) {
            log_error("IPv6 support requested (--ipv6-only) but ip6tables not available.");
            return -1;
        }
        if (has_iptables()) {
            CHECK(apply_block_family(AF_INET, id, cg));
        }
    }

    if (g_ctx.has_override_dns) {
        if (!g_ctx.ipv6_only && has_iptables()) {
            CHECK(apply_dns_override_for_family(AF_INET, id, cg));
        }
        if (!g_ctx.ipv4_only && has_ip6tables()) {
            CHECK(apply_dns_override_for_family(AF_INET6, id, cg));
        }
    }
    return 0;
}

int setup_iptables(void) {
    pid_t id = g_ctx.instance_pid;
    CgroupMatch cg;
    init_cgroup_match(&cg, id);

    switch (g_ctx.mode) {
        case MODE_REDIRECT: return setup_redirect(id, &cg);
        case MODE_TPROXY:   return setup_tproxy(id, &cg);
        case MODE_TRACE:    return setup_trace(id, &cg);
        case MODE_DIRECT:   return setup_direct(id, &cg);
    }
    return -1;
}

void cleanup_iptables(void) {
    pid_t id = g_ctx.instance_pid;
    if (id <= 0 || g_ctx.created_resources == 0) return;

    CgroupMatch cg;
    init_cgroup_match(&cg, id);
    ParentMatch cg_pm = { .use_mark = false, .cg = &cg, .mark_hex = NULL };

    uint32_t mark = get_tproxy_mark(id);
    char mark_hex[32];
    snprintf(mark_hex, sizeof(mark_hex), "0x%x", mark);
    ParentMatch mark_pm = { .use_mark = true, .cg = NULL, .mark_hex = mark_hex };

    typedef struct {
        const char *table;
        const char *prefix;
        const char *parent;
        uint32_t flag;
        bool ipv6;
        bool use_mark;
    } ChainCleanupDesc;

    static const ChainCleanupDesc chains[] = {
        { "nat",    "RD_OUT",  "OUTPUT",     RES_V4_RD,  false, false },
        { "nat",    "RD_OUT",  "OUTPUT",     RES_V6_RD,  true,  false },
        { "raw",    "BLK_OUT", "OUTPUT",     RES_V4_BLK, false, false },
        { "raw",    "BLK_OUT", "OUTPUT",     RES_V6_BLK, true,  false },
        { "mangle", "TP_PRE",  "PREROUTING", RES_V4_TP,  false, true  },
        { "mangle", "TP_OUT",  "OUTPUT",     RES_V4_TP,  false, false },
        { "mangle", "TP_PRE",  "PREROUTING", RES_V6_TP,  true,  true  },
        { "mangle", "TP_OUT",  "OUTPUT",     RES_V6_TP,  true,  false },
        { "nat",    "TP_DNS",  "OUTPUT",     RES_V4_DNS, false, false },
        { "nat",    "TP_DNS",  "OUTPUT",     RES_V6_DNS, true,  false },
        { "raw",    "TR_OUT",  "OUTPUT",     RES_V4_TR,  false, false },
        { "raw",    "TR_OUT",  "OUTPUT",     RES_V6_TR,  true,  false },
    };

    char chain[64];
    for (size_t i = 0; i < sizeof(chains) / sizeof(chains[0]); i++) {
        if (g_ctx.created_resources & chains[i].flag) {
            const char *ipt_cmd = chains[i].ipv6 ? "ip6tables" : "iptables";
            get_chain_name(chain, sizeof(chain), chains[i].prefix, id, chains[i].ipv6);
            destroy_chain(chains[i].table, chain, chains[i].parent, ipt_cmd,
                          chains[i].use_mark ? &mark_pm : &cg_pm);
        }
    }

    if (g_ctx.created_resources & RES_V4_TP_ROUTE) {
        cleanup_tproxy_routing(mark, AF_INET);
    }
    if (g_ctx.created_resources & RES_V6_TP_ROUTE) {
        cleanup_tproxy_routing(mark, AF_INET6);
    }
    g_ctx.created_resources = 0;
}

static bool is_cproxy_chain_name(const char *name) {
    static const char *const prefixes[] = {
        "CP_RD_OUT_",  "CP6_RD_OUT_",
        "CP_TP_PRE_",  "CP6_TP_PRE_",
        "CP_TP_OUT_",  "CP6_TP_OUT_",
        "CP_TP_DNS_",  "CP6_TP_DNS_",
        "CP_TR_OUT_",  "CP6_TR_OUT_",
        "CP_BLK_OUT_", "CP6_BLK_OUT_"
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        if (strncmp(name, prefixes[i], strlen(prefixes[i])) == 0) {
            return true;
        }
    }
    return false;
}

static bool tokens_jump_to_chain(const char **tokens, int ntok, const char *target_chain) {
    for (int k = 2; k + 1 < ntok; k++) {
        if ((strcmp(tokens[k], "-j") == 0 || strcmp(tokens[k], "-g") == 0) &&
            strcmp(tokens[k + 1], target_chain) == 0) {
            return true;
        }
    }
    return false;
}

// Fallback for iptables-nft when a stale rule references an already-deleted cgroup path:
// deleting by spec fails with ENOENT, whereas deleting by 1-based rule index succeeds.
static void delete_stale_jumps_by_linenum(const char *parent_chain, const char *stale_chain,
                                          const char *table, const char *ipt_cmd) {
    CmdBuf list_cmd;
    cmd_init(&list_cmd, ipt_cmd);
    cmd_add(&list_cmd, "-w");
    cmd_add2(&list_cmd, "-t", table);
    cmd_add2(&list_cmd, "-S", parent_chain);

    pid_t popen_pid = -1;
    FILE *fp = cmd_popen(&list_cmd, &popen_pid);
    if (!fp) return;

    int *matching_nums = NULL;
    int match_count = 0;
    int match_cap = 0;
    int rule_num = 0;

    size_t plen = strlen(parent_chain);
    char line[4096];
    while (fgets(line, sizeof(line), fp)) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';

        if (strncmp(line, "-A ", 3) != 0 ||
            strncmp(line + 3, parent_chain, plen) != 0 ||
            (line[3 + plen] != ' ' && line[3 + plen] != '\t' && line[3 + plen] != '\0')) {
            continue;
        }
        rule_num++;

        const char *tokens[CMD_MAX_ARGS];
        int ntok = cmd_parse_iptables_rule(line, tokens, CMD_MAX_ARGS);
        if (ntok >= 4 && tokens_jump_to_chain(tokens, ntok, stale_chain)) {
            if (match_count >= match_cap) {
                int new_cap = (match_cap == 0) ? 8 : match_cap * 2;
                int *tmp = realloc(matching_nums, (size_t)new_cap * sizeof(int));
                if (!tmp) break;
                matching_nums = tmp;
                match_cap = new_cap;
            }
            matching_nums[match_count++] = rule_num;
        }
    }
    cmd_pclose(fp, popen_pid);

    for (int i = match_count - 1; i >= 0; i--) {
        char num_str[16];
        snprintf(num_str, sizeof(num_str), "%d", matching_nums[i]);
        cmd_run_args(true, ipt_cmd, "-w", "-t", table, "-D", parent_chain, num_str, NULL);
    }
    free(matching_nums);
}

static void delete_rule_if_jumps_to(const char *rule_line, const char *stale_chain,
                                    const char *table, const char *ipt_cmd) {
    char work[4096];
    if (snprintf(work, sizeof(work), "%s", rule_line) >= (int)sizeof(work)) {
        return;
    }

    const char *tokens[CMD_MAX_ARGS];
    int ntok = cmd_parse_iptables_rule(work, tokens, CMD_MAX_ARGS);
    if (ntok < 4) return;
    if (strcmp(tokens[0], "-A") != 0) return;
    if (strcmp(tokens[1], stale_chain) == 0) return; // Rules inside stale chain are flushed with -F
    if (!tokens_jump_to_chain(tokens, ntok, stale_chain)) return;

    CmdBuf del;
    cmd_init(&del, ipt_cmd);
    cmd_add(&del, "-w");
    cmd_add2(&del, "-t", table);
    cmd_add(&del, "-D");
    for (int k = 1; k < ntok; k++) {
        cmd_add(&del, tokens[k]);
    }
    if (cmd_run(&del, true) != 0 && !g_ctx.dry_run) {
        delete_stale_jumps_by_linenum(tokens[1], stale_chain, table, ipt_cmd);
    }
}

static void cleanup_chains_in_table(const char *table, const char *ipt_cmd) {
    CmdBuf list_cmd;
    cmd_init(&list_cmd, ipt_cmd);
    cmd_add(&list_cmd, "-w");
    cmd_add2(&list_cmd, "-t", table);
    cmd_add(&list_cmd, "-S");

    pid_t popen_pid = -1;
    FILE *fp = cmd_popen(&list_cmd, &popen_pid);
    if (!fp) return;

    char **all_rules = NULL;
    int rule_count = 0;
    int rule_capacity = 0;

    char **stale_chains = NULL;
    int stale_count = 0;
    int stale_capacity = 0;

    char line[4096];
    while (fgets(line, sizeof(line), fp)) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';

        if (rule_count >= rule_capacity) {
            int new_cap = (rule_capacity == 0) ? 64 : rule_capacity * 2;
            char **temp = realloc(all_rules, (size_t)new_cap * sizeof(char *));
            if (!temp) {
                perror("realloc failed");
                break;
            }
            all_rules = temp;
            rule_capacity = new_cap;
        }
        char *rule_copy = strdup(line);
        if (!rule_copy) {
            perror("strdup failed");
            break;
        }
        all_rules[rule_count++] = rule_copy;

        if (strncmp(line, "-N CP", 5) == 0) {
            char name[64];
            if (sscanf(line + 3, "%63s", name) == 1 && is_cproxy_chain_name(name)) {
                char *last_underscore = strrchr(name, '_');
                long parsed_pid = 0;
                if (last_underscore &&
                    parse_strict_long(last_underscore + 1, 1, MAX_LINUX_PID, &parsed_pid) == 0 &&
                    !is_pid_alive((pid_t)parsed_pid)) {
                    if (stale_count >= stale_capacity) {
                        int new_cap = (stale_capacity == 0) ? 16 : stale_capacity * 2;
                        char **temp = realloc(stale_chains, (size_t)new_cap * sizeof(char *));
                        if (!temp) {
                            perror("realloc failed");
                            break;
                        }
                        stale_chains = temp;
                        stale_capacity = new_cap;
                    }
                    char *name_copy = strdup(name);
                    if (!name_copy) {
                        perror("strdup failed");
                        break;
                    }
                    stale_chains[stale_count++] = name_copy;
                }
            }
        }
    }
    cmd_pclose(fp, popen_pid);

    if (stale_count > 0) {
        for (int i = 0; i < stale_count; i++) {
            log_debug("Cleaning up stale chain %s in table %s", stale_chains[i], table);
            for (int j = 0; j < rule_count; j++) {
                if (strncmp(all_rules[j], "-A ", 3) == 0) {
                    delete_rule_if_jumps_to(all_rules[j], stale_chains[i], table, ipt_cmd);
                }
            }
        }

        for (int i = 0; i < stale_count; i++) {
            cmd_run_args(true, ipt_cmd, "-w", "-t", table, "-F", stale_chains[i], NULL);
            int rc = cmd_run_args(true, ipt_cmd, "-w", "-t", table, "-X", stale_chains[i], NULL);
            if (g_ctx.dry_run) {
                log_info("[DRY-RUN] Would remove stale chain: %s (table: %s)", stale_chains[i], table);
            } else if (rc == 0) {
                log_info("Removed stale chain: %s (table: %s)", stale_chains[i], table);
            } else {
                log_warn("Failed to remove stale chain: %s (table: %s)", stale_chains[i], table);
            }
            free(stale_chains[i]);
        }
    }

    for (int i = 0; i < rule_count; i++) free(all_rules[i]);
    free(all_rules);
    free(stale_chains);
}

static void cleanup_stale_ip_rules(void) {
    if (!has_ip_cmd()) return;

    const int families[] = { AF_INET, AF_INET6 };
    for (int i = 0; i < 2; i++) {
        int family = families[i];
        if (family == AF_INET6 && !has_ipv6_kernel()) continue;

        CmdBuf list_cmd;
        ip_cmd_init(&list_cmd, family);
        cmd_add2(&list_cmd, "rule", "show");

        pid_t popen_pid = -1;
        FILE *fp = cmd_popen(&list_cmd, &popen_pid);
        if (!fp) continue;

        char line[512];
        while (fgets(line, sizeof(line), fp)) {
            unsigned int mark = 0, table = 0;
            char *p = strstr(line, "fwmark 0x");
            if (!p) continue;

            char *endptr = NULL;
            unsigned long parsed_mark = strtoul(p + 9, &endptr, 16);
            // Ignore masked fwmark rules (e.g., fwmark 0x1234/0xffff)
            if (endptr == p + 9 || (*endptr != ' ' && *endptr != '\t' && *endptr != '\n' && *endptr != '\0')) {
                continue;
            }
            pid_t pid = 0;
            if (!parse_cproxy_mark_to_pid(parsed_mark, &pid)) {
                continue;
            }
            mark = (unsigned int)parsed_mark;

            char *tp = strstr(line, "lookup ");
            int offset = 7;
            if (!tp) {
                tp = strstr(line, "table ");
                offset = 6;
            }
            if (!tp || sscanf(tp + offset, "%u", &table) != 1) continue;
            if (mark != table) continue;

            if (is_pid_alive(pid)) continue;

            // Verify this table was actually created by cproxy (contains "local" and "dev lo"
            // and no foreign routes) to avoid accidentally destroying WireGuard or custom tables.
            char table_dec[32], mark_hex[32];
            snprintf(table_dec, sizeof(table_dec), "%u", table);
            snprintf(mark_hex, sizeof(mark_hex), "0x%x", mark);

            bool has_cproxy_local = false, has_foreign = false;
            table_has_routes(family, table_dec, &has_cproxy_local, &has_foreign);
            if (!has_cproxy_local || has_foreign) continue;

            if (g_ctx.dry_run) {
                log_info("[DRY-RUN] Would remove stale ip rule for mark %s (table %u)", mark_hex, table);
                continue;
            }

            if (cleanup_tproxy_routing(mark, family) > 0) {
                log_info("Removed stale ip rule for mark %s (table %u)", mark_hex, table);
            }
        }
        cmd_pclose(fp, popen_pid);
    }
}

void cleanup_stale_iptables(void) {
    const char *tables[] = {"nat", "mangle", "raw", "filter"};
    for (int i = 0; i < 4; i++) {
        if (has_iptables()) {
            cleanup_chains_in_table(tables[i], "iptables");
        }
        if (has_ip6tables()) {
            cleanup_chains_in_table(tables[i], "ip6tables");
        }
    }

    cleanup_stale_ip_rules();
}
