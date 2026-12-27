#!/bin/bash
# Test script for cproxy

ORIG_UID=$(id -u)
ORIG_GID=$(id -g)
TMP_HOSTS=""
TMP_FIFO=""

cleanup_test_sh() {
    if [ -f ./cproxy ]; then
        sudo chown "${ORIG_UID}:${ORIG_GID}" ./cproxy 2>/dev/null || true
        sudo chmod 0755 ./cproxy 2>/dev/null || true
    fi
    sudo ip rule del fwmark 0x12345 table 74565 2>/dev/null || true
    sudo ip rule del fwmark 0x43500100 table 1129316608 2>/dev/null || true
    sudo iptables -w -t nat -F CP_RD_OUT_4194303 2>/dev/null || true
    sudo iptables -w -t nat -X CP_RD_OUT_4194303 2>/dev/null || true
    [ -n "$TMP_HOSTS" ] && rm -f "$TMP_HOSTS"
    [ -n "$TMP_FIFO" ] && rm -f "$TMP_FIFO"
}
trap cleanup_test_sh EXIT

# Check if built
if [ ! -f ./cproxy ]; then
    echo "cproxy not found, building..."
    make
fi

# 1. Check help output
./cproxy --help > /dev/null
if [ $? -eq 0 ]; then
    echo "[PASS] --help works"
else
    echo "[FAIL] --help failed"
    exit 1
fi

# 2. Check version output
./cproxy --version | grep -q "cproxy version"
if [ $? -eq 0 ]; then
    echo "[PASS] --version works"
else
    echo "[FAIL] --version failed"
    exit 1
fi

# 3. Dry-run test
sudo ./cproxy --dry-run --mode tproxy --port 1080 --bypass 1.1.1.1 -- ls > /dev/null
if [ $? -eq 0 ]; then
    echo "[PASS] --dry-run works"
else
    echo "[FAIL] --dry-run failed"
    exit 1
fi

# 4. Parsing test with --hosts, --resolvconf, --user, --env, and --mount
sudo ./cproxy --dry-run --mode redirect --port 1080 --hosts /dev/null --resolvconf /dev/null -u nobody -e TEST=1 -M /dev/null:/etc/machine-id -- ls > /dev/null
if [ $? -eq 0 ]; then
    echo "[PASS] Extra feature flags work"
else
    echo "[FAIL] Extra feature flags failed"
    exit 1
fi

# 5. Exit code propagation test
sudo ./cproxy --mode redirect --port 1080 -- /non_existent_binary_xyz_12345 > /dev/null 2>&1
STATUS=$?
if [ $STATUS -eq 127 ]; then
    echo "[PASS] Command not found returns 127"
else
    echo "[FAIL] Expected exit code 127 for command not found, got $STATUS"
    exit 1
fi

sudo ./cproxy --mode redirect --port 1080 -- ./Makefile > /dev/null 2>&1
STATUS=$?
if [ $STATUS -eq 126 ]; then
    echo "[PASS] Non-executable command returns 126"
else
    echo "[FAIL] Expected exit code 126 for non-executable file, got $STATUS"
    exit 1
fi

# 6. SetUID security check (--mount rejected when non-root)
./cproxy -M /dev/null:/tmp/test_cproxy -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] --mount rejected for non-root user"
else
    echo "[FAIL] --mount was allowed for non-root user"
    exit 1
fi

# 7. Invalid PID check
sudo ./cproxy -i 9999999 > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Non-existent PID rejected"
else
    echo "[FAIL] Non-existent PID was accepted"
    exit 1
fi

# 8. Conflict between --pid and command
sudo ./cproxy -i $$ -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Simultaneous --pid and command rejected"
else
    echo "[FAIL] Simultaneous --pid and command was accepted"
    exit 1
fi

# 9. Verify sudo / privilege elevation, HOME preservation, and SetUID restrictions
sudo chown root:root cproxy && sudo chmod 4755 cproxy
OUTPUT=$(./cproxy --mode redirect --port 1080 -- sudo whoami 2>&1)
if [[ "$OUTPUT" == *"root"* ]]; then
    echo "[PASS] sudo works correctly under setuid cproxy"
else
    echo "[FAIL] sudo failed under cproxy: $OUTPUT"
    exit 1
fi

CUSTOM_HOME_OUT=$(HOME=/tmp/cproxy_custom_home ./cproxy --mode direct -- sh -c 'echo "$HOME"')
if [ "$CUSTOM_HOME_OUT" = "/tmp/cproxy_custom_home" ]; then
    echo "[PASS] SetUID mode preserves caller HOME environment"
else
    echo "[FAIL] SetUID mode clobbered HOME: $CUSTOM_HOME_OUT"
    exit 1
fi

./cproxy --clean > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] --clean rejected in SetUID mode"
else
    echo "[FAIL] --clean was allowed in SetUID mode"
    exit 1
fi

TMP_HOSTS=$(mktemp)
echo "127.0.2.9 cproxy-setuid.test" > "$TMP_HOSTS"
NNP_OUT=$(./cproxy --mode direct --hosts "$TMP_HOSTS" -- sh -c 'grep -E "^NoNewPrivs:" /proc/self/status; cat /etc/hosts')
if echo "$NNP_OUT" | grep -q "NoNewPrivs:[[:space:]]*1" && echo "$NNP_OUT" | grep -q "cproxy-setuid.test"; then
    echo "[PASS] SetUID --hosts mounts safely and enables NoNewPrivs"
else
    echo "[FAIL] SetUID --hosts failed NoNewPrivs or mount check: $NNP_OUT"
    exit 1
fi
rm -f "$TMP_HOSTS"
TMP_HOSTS=""

TMP_FIFO=$(mktemp -u /tmp/cproxy_fifo.XXXXXX)
mkfifo "$TMP_FIFO"
./cproxy --mode direct --hosts "$TMP_FIFO" -- true > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] SetUID --hosts rejects FIFO without hanging"
else
    echo "[FAIL] SetUID --hosts accepted FIFO"
    exit 1
fi
rm -f "$TMP_FIFO"
TMP_FIFO=""

./cproxy --mode direct --hosts /tmp -- true > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] SetUID --hosts rejects directory"
else
    echo "[FAIL] SetUID --hosts accepted directory"
    exit 1
fi

if [ -e /etc/shadow ] && [ ! -r /etc/shadow ]; then
    ./cproxy --mode direct --hosts /etc/shadow -- true > /dev/null 2>&1
    if [ $? -ne 0 ]; then
        echo "[PASS] SetUID --hosts rejects unreadable root-only file"
    else
        echo "[FAIL] SetUID --hosts accepted unreadable root-only file"
        exit 1
    fi
fi

# Restore normal permissions after SetUID tests
sudo chown "${ORIG_UID}:${ORIG_GID}" cproxy && sudo chmod 0755 cproxy

# 10. IPv4-only and IPv6-only dry run tests
sudo ./cproxy -D -4 --mode tproxy --port 1080 -- ls > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "[PASS] -4/--ipv4-only works in dry run (tproxy)"
else
    echo "[FAIL] -4/--ipv4-only failed in dry run (tproxy)"
    exit 1
fi

sudo ./cproxy -D -6 --mode tproxy --port 1080 -- ls > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "[PASS] -6/--ipv6-only works in dry run (tproxy)"
else
    echo "[FAIL] -6/--ipv6-only failed in dry run (tproxy)"
    exit 1
fi

sudo ./cproxy -D -4 --mode redirect --port 1080 -- ls > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "[PASS] -4/--ipv4-only works in dry run (redirect)"
else
    echo "[FAIL] -4/--ipv4-only failed in dry run (redirect)"
    exit 1
fi

sudo ./cproxy -D -6 --mode redirect --port 1080 -- ls > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "[PASS] -6/--ipv6-only works in dry run (redirect)"
else
    echo "[FAIL] -6/--ipv6-only failed in dry run (redirect)"
    exit 1
fi

# 11. Conflict between -4 and -6
./cproxy -4 -6 -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Simultaneous -4 and -6 rejected"
else
    echo "[FAIL] Simultaneous -4 and -6 accepted"
    exit 1
fi

# 12. DNS override family validation
./cproxy -4 -o 2001:db8::1 -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] IPv6 DNS override rejected with -4"
else
    echo "[FAIL] IPv6 DNS override accepted with -4"
    exit 1
fi

./cproxy -6 -o 1.1.1.1 -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] IPv4 DNS override rejected with -6"
else
    echo "[FAIL] IPv4 DNS override accepted with -6"
    exit 1
fi

# 13. Direct mode and --no-proxy tests
sudo ./cproxy -D --mode direct -- ls > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "[PASS] --mode direct works in dry run"
else
    echo "[FAIL] --mode direct failed in dry run"
    exit 1
fi

sudo ./cproxy -D --no-proxy -- ls > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "[PASS] --no-proxy works in dry run"
else
    echo "[FAIL] --no-proxy failed in dry run"
    exit 1
fi

sudo ./cproxy -D --mode direct -4 -- ls > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "[PASS] --mode direct -4 works in dry run"
else
    echo "[FAIL] --mode direct -4 failed in dry run"
    exit 1
fi

sudo ./cproxy -D --mode direct -6 -- ls > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "[PASS] --mode direct -6 works in dry run"
else
    echo "[FAIL] --mode direct -6 failed in dry run"
    exit 1
fi

sudo ./cproxy -D --mode direct -o 1.1.1.1 -- ls > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "[PASS] --mode direct with --override-dns works in dry run"
else
    echo "[FAIL] --mode direct with --override-dns failed in dry run"
    exit 1
fi

# 14. Direct mode live CPROXY_ENV verification
OUTPUT=$(sudo ./cproxy --mode direct -- sh -c 'echo $CPROXY_ENV')
if [ "$OUTPUT" = "cproxy/direct" ]; then
    echo "[PASS] CPROXY_ENV is set to cproxy/direct in direct mode"
else
    echo "[FAIL] Unexpected CPROXY_ENV in direct mode: $OUTPUT"
    exit 1
fi

# 15. Invalid --env format rejection
./cproxy -e INVALID_FORMAT -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Invalid --env format without '=' rejected"
else
    echo "[FAIL] Invalid --env format without '=' was accepted"
    exit 1
fi

./cproxy -e =EMPTY_KEY -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Invalid --env format with empty key rejected"
else
    echo "[FAIL] Invalid --env format with empty key was accepted"
    exit 1
fi

# 16. Conflict between --redirect-dns and --override-dns
./cproxy -d -o 1.1.1.1 -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Simultaneous --redirect-dns and --override-dns rejected"
else
    echo "[FAIL] Simultaneous --redirect-dns and --override-dns was accepted"
    exit 1
fi

# 17. Redirect mode with --override-dns in dry run
sudo ./cproxy -D --mode redirect --override-dns 1.1.1.1 -- ls > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "[PASS] --mode redirect with --override-dns works in dry run"
else
    echo "[FAIL] --mode redirect with --override-dns failed in dry run"
    exit 1
fi

# 18. --help writes to stdout (not stderr)
HELP_STDERR=$(./cproxy --help 2>&1 > /dev/null)
if [ -z "$HELP_STDERR" ]; then
    echo "[PASS] --help writes cleanly to stdout"
else
    echo "[FAIL] --help wrote to stderr: $HELP_STDERR"
    exit 1
fi

# 19. --redirect-dns does not emit false --override-dns warning
REDIR_DNS_WARN=$(sudo ./cproxy -D --mode redirect --redirect-dns --port 1080 -- ls 2>&1)
if echo "$REDIR_DNS_WARN" | grep -q "No --override-dns provided"; then
    echo "[FAIL] --redirect-dns emitted false --override-dns warning"
    exit 1
else
    echo "[PASS] --redirect-dns does not emit false --override-dns warning"
fi

# 20. Accurate network mode logging in redirect mode
REDIR_NET_LOG=$(sudo ./cproxy -D -V --mode redirect --port 1080 -- ls 2>&1)
if echo "$REDIR_NET_LOG" | grep -q "Network: IPv4 only (IPv6 dropped to prevent leaks)"; then
    echo "[PASS] Accurate network mode logged in redirect mode"
else
    echo "[FAIL] Inaccurate network mode logged in redirect mode: $REDIR_NET_LOG"
    exit 1
fi

# 21. Excessively long --mount string rejected
LONG_MOUNT=$(printf 'a%.0s' {1..9000})
./cproxy -M "$LONG_MOUNT:$LONG_MOUNT" -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Excessively long --mount argument rejected"
else
    echo "[FAIL] Excessively long --mount argument accepted"
    exit 1
fi

# 22. Reject --user and --env when --pid is specified
sudo ./cproxy -i $$ -u nobody > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Simultaneous --pid and --user rejected"
else
    echo "[FAIL] Simultaneous --pid and --user accepted"
    exit 1
fi

sudo ./cproxy -i $$ -e TEST=1 > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Simultaneous --pid and --env rejected"
else
    echo "[FAIL] Simultaneous --pid and --env accepted"
    exit 1
fi

# 23. Reject oversized username (> 63 chars)
LONG_USER=$(printf 'u%.0s' {1..80})
sudo ./cproxy -u "$LONG_USER" -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Oversized username rejected"
else
    echo "[FAIL] Oversized username accepted"
    exit 1
fi

# 24. Non-root --dry-run works without sudo and does NOT execute the target command
DRY_MARKER=$(mktemp -u)
DRY_OUT=$(./cproxy --dry-run -- touch "$DRY_MARKER" 2>&1)
DRY_RC=$?
if [ $DRY_RC -eq 0 ] && [ ! -e "$DRY_MARKER" ]; then
    echo "[PASS] Non-root --dry-run works and does not execute target command"
else
    rm -f "$DRY_MARKER"
    echo "[FAIL] Non-root --dry-run failed (rc=$DRY_RC): $DRY_OUT"
    exit 1
fi

# 25. Warn on invalid CPROXY_BYPASS environment variable
WARN_OUT=$(sudo CPROXY_BYPASS="not_a_valid_ip" ./cproxy -D -- ls 2>&1)
if echo "$WARN_OUT" | grep -q "Warning: Invalid CPROXY_BYPASS"; then
    echo "[PASS] Invalid CPROXY_BYPASS emits warning"
else
    echo "[FAIL] Invalid CPROXY_BYPASS did not emit warning: $WARN_OUT"
    exit 1
fi

# 26. Safe stale cleanup does not remove third-party routing rules (e.g. WireGuard)
sudo ip rule add fwmark 0x12345 table 74565 2>/dev/null
sudo ./cproxy --clean > /dev/null 2>&1
RULE_REMAINS=$(ip rule show | grep "74565")
sudo ip rule del fwmark 0x12345 table 74565 2>/dev/null
if [ -n "$RULE_REMAINS" ]; then
    echo "[PASS] Stale cleanup preserves third-party policy routing rules"
else
    echo "[FAIL] Stale cleanup deleted third-party policy routing rule"
    exit 1
fi

# 27. POSIX getopt stop-at-command: target flags without '--' are not stolen by cproxy
./cproxy -D ls -l -h > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "[PASS] Target flags without '--' are preserved (POSIX option parsing)"
else
    echo "[FAIL] Target flags without '--' were consumed by cproxy"
    exit 1
fi

# 28. Reject invalid mode/option combinations and empty --user
./cproxy --mode tproxy --redirect-dns -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] --redirect-dns rejected in tproxy mode"
else
    echo "[FAIL] --redirect-dns accepted in tproxy mode"
    exit 1
fi

./cproxy --mode trace --override-dns 1.1.1.1 -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] --override-dns rejected in trace mode"
else
    echo "[FAIL] --override-dns accepted in trace mode"
    exit 1
fi

./cproxy --mode redirect --override-dns 2001:db8::1 -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] IPv6 --override-dns rejected in IPv4 redirect mode"
else
    echo "[FAIL] IPv6 --override-dns accepted in IPv4 redirect mode"
    exit 1
fi

sudo ./cproxy -u "" -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Empty --user rejected"
else
    echo "[FAIL] Empty --user accepted"
    exit 1
fi

# 29. Strict bypass CIDR validation and canonicalization
./cproxy -D --bypass "1.2.3.4/ 24" -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Whitespace in bypass CIDR rejected"
else
    echo "[FAIL] Whitespace in bypass CIDR accepted"
    exit 1
fi

./cproxy -D --bypass "1.2.3.4/+24" -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Leading '+' in bypass CIDR rejected"
else
    echo "[FAIL] Leading '+' in bypass CIDR accepted"
    exit 1
fi

CANON_OUT=$(./cproxy -D --bypass "1.2.3.4/0024" -- ls 2>&1)
if [ $? -eq 0 ] && echo "$CANON_OUT" | grep -q "1.2.3.4/24"; then
    echo "[PASS] Bypass CIDR canonicalized cleanly"
else
    echo "[FAIL] Bypass CIDR canonicalization failed: $CANON_OUT"
    exit 1
fi

# 30. --clean rejected when combined with a command or --pid
sudo ./cproxy --clean -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] --clean combined with command rejected"
else
    echo "[FAIL] --clean combined with command was accepted"
    exit 1
fi

sudo ./cproxy --clean -i $$ > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] --clean combined with --pid rejected"
else
    echo "[FAIL] --clean combined with --pid was accepted"
    exit 1
fi

# 31. Non-existent --user rejected early in --dry-run
sudo ./cproxy -D -u nonexistent_cproxy_user_xyz -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Non-existent --user rejected early"
else
    echo "[FAIL] Non-existent --user was accepted in dry-run"
    exit 1
fi

# 32. --mode trace honors -4 and -6 blocking
TRACE4_OUT=$(./cproxy -D --mode trace -4 -- ls 2>&1)
if [ $? -eq 0 ] && echo "$TRACE4_OUT" | grep -q "CP6_BLK_OUT_"; then
    echo "[PASS] --mode trace -4 blocks IPv6"
else
    echo "[FAIL] --mode trace -4 did not emit IPv6 block chain: $TRACE4_OUT"
    exit 1
fi

TRACE6_OUT=$(./cproxy -D --mode trace -6 -- ls 2>&1)
if [ $? -eq 0 ] && echo "$TRACE6_OUT" | grep -q "CP_BLK_OUT_"; then
    echo "[PASS] --mode trace -6 blocks IPv4"
else
    echo "[FAIL] --mode trace -6 did not emit IPv4 block chain: $TRACE6_OUT"
    exit 1
fi

# 33. Verbose mode keeps wrapped command stdout pure and avoids spurious [ERROR] logs
VERBOSE_ERR_FILE=$(mktemp)
VERBOSE_OUT=$(sudo ./cproxy -V --mode redirect --port 1080 -- echo "clean_stdout_only" 2>"$VERBOSE_ERR_FILE")
VERBOSE_RC=$?
VERBOSE_ERR=$(cat "$VERBOSE_ERR_FILE")
rm -f "$VERBOSE_ERR_FILE"
if [ $VERBOSE_RC -eq 0 ] && [ "$VERBOSE_OUT" = "clean_stdout_only" ] && ! echo "$VERBOSE_ERR" | grep -q "\[ERROR\]"; then
    echo "[PASS] Verbose mode keeps stdout clean and avoids spurious [ERROR] logs"
else
    echo "[FAIL] Verbose mode check failed (rc=$VERBOSE_RC, out='$VERBOSE_OUT', err='$VERBOSE_ERR')"
    exit 1
fi

# 34. --dns-port without --redirect-dns emits warning
DNSPORT_WARN=$(./cproxy -D --mode redirect --dns-port 1053 -- ls 2>&1)
if echo "$DNSPORT_WARN" | grep -q "Warning: --dns-port has no effect"; then
    echo "[PASS] Unused --dns-port emits warning"
else
    echo "[FAIL] Unused --dns-port did not emit warning: $DNSPORT_WARN"
    exit 1
fi

# 35. Excessive --bypass rule count rejected
MANY_BYPASS=$(python3 -c 'print(",".join(f"10.0.{i//256}.{i%256}" for i in range(1030)))')
./cproxy -D --bypass "$MANY_BYPASS" -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] Excessive --bypass rule count rejected"
else
    echo "[FAIL] Excessive --bypass rule count was accepted"
    exit 1
fi

# 36. SIGPIPE resilience when downstream pipe closes early (cproxy completes cleanup and returns child status)
sudo ./cproxy -V --mode redirect --port 1080 -- true 2>&1 | head -n 1 > /dev/null
PIPE_RC=${PIPESTATUS[0]}
LEAKED_PIPE_CHAINS=$(sudo iptables -w -t nat -S 2>/dev/null | grep -E '^-N CP_' || true)
if [ $PIPE_RC -eq 0 ] && [ -z "$LEAKED_PIPE_CHAINS" ]; then
    echo "[PASS] SIGPIPE handled gracefully without crashing cproxy or leaking rules"
else
    echo "[FAIL] cproxy failed SIGPIPE resilience check (rc=$PIPE_RC, leaked='$LEAKED_PIPE_CHAINS')"
    exit 1
fi

# 37. Closed stdout/stderr safety (sync pipe never aliases stderr)
sudo ./cproxy --mode redirect --port 1080 -- true 1>&- 2>&-
CLOSED_FD_RC=$?
LEAKED_FD_CHAINS=$(sudo iptables -w -t nat -S 2>/dev/null | grep -E '^-N CP_' || true)
if [ $CLOSED_FD_RC -eq 0 ] && [ -z "$LEAKED_FD_CHAINS" ]; then
    echo "[PASS] Closed stdout/stderr handled safely without leaking rules"
else
    echo "[FAIL] Closed stdout/stderr check failed (rc=$CLOSED_FD_RC, leaked='$LEAKED_FD_CHAINS')"
    exit 1
fi

# 38. Trace mode CPROXY_ENV and TProxy --resolvconf warning suppression
TRACE_ENV_OUT=$(sudo ./cproxy --mode trace -- sh -c 'echo "$CPROXY_ENV"')
if [ "$TRACE_ENV_OUT" = "cproxy/trace" ]; then
    echo "[PASS] CPROXY_ENV is set to cproxy/trace in trace mode"
else
    echo "[FAIL] Unexpected CPROXY_ENV in trace mode: $TRACE_ENV_OUT"
    exit 1
fi

TPROXY_RESOLV_WARN=$(./cproxy -D --mode tproxy --resolvconf /dev/null -- ls 2>&1)
if echo "$TPROXY_RESOLV_WARN" | grep -q "No --override-dns provided"; then
    echo "[FAIL] TProxy with --resolvconf emitted false --override-dns warning"
    exit 1
else
    echo "[PASS] TProxy with --resolvconf suppresses false --override-dns warning"
fi

# 39. --mount rejects file-onto-directory and directory-onto-file type mismatches early
sudo ./cproxy -D -M /etc/hosts:/tmp -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] --mount file-onto-directory mismatch rejected early"
else
    echo "[FAIL] --mount file-onto-directory mismatch was accepted"
    exit 1
fi

sudo ./cproxy -D -M /tmp:/etc/hosts -- ls > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[PASS] --mount directory-onto-file mismatch rejected early"
else
    echo "[FAIL] --mount directory-onto-file mismatch was accepted"
    exit 1
fi

# 40. Unused --port in direct/trace modes emits warning
PORT_WARN_DIRECT=$(./cproxy -D --mode direct --port 8080 -- ls 2>&1)
PORT_WARN_TRACE=$(./cproxy -D --mode trace --port 8080 -- ls 2>&1)
if echo "$PORT_WARN_DIRECT" | grep -q "Warning: --port has no effect in direct mode" && \
   echo "$PORT_WARN_TRACE" | grep -q "Warning: --port has no effect in trace mode"; then
    echo "[PASS] Unused --port emits warning in direct and trace modes"
else
    echo "[FAIL] Unused --port did not emit expected warnings (direct='$PORT_WARN_DIRECT', trace='$PORT_WARN_TRACE')"
    exit 1
fi

# 41. TProxy uses high 0x43500000 mark/table prefix and --clean preserves third-party rules in that range
TP_HIGH_MARK_OUT=$(./cproxy -D --mode tproxy -- ls 2>&1)
if echo "$TP_HIGH_MARK_OUT" | grep -q "fwmark 0x43"; then
    echo "[PASS] TProxy uses high mark/table offset outside 16-bit table range"
else
    echo "[FAIL] TProxy did not use high mark/table offset: $TP_HIGH_MARK_OUT"
    exit 1
fi

sudo ip rule add fwmark 0x43500100 table 1129316608 2>/dev/null
sudo ./cproxy --clean > /dev/null 2>&1
HIGH_RULE_REMAINS=$(ip rule show | grep "1129316608")
sudo ip rule del fwmark 0x43500100 table 1129316608 2>/dev/null
if [ -n "$HIGH_RULE_REMAINS" ]; then
    echo "[PASS] Stale cleanup preserves third-party rules in high mark range"
else
    echo "[FAIL] Stale cleanup deleted third-party rule in high mark range"
    exit 1
fi

# 42. Same-family --bypass CIDRs are batched into a single iptables -d argument
BATCH_BYPASS_OUT=$(./cproxy -D --bypass "10.0.0.0/8,192.168.0.0/16,172.16.0.0/12" -- ls 2>&1)
if echo "$BATCH_BYPASS_OUT" | grep -q -- "-d 10.0.0.0/8,192.168.0.0/16,172.16.0.0/12 -j RETURN"; then
    echo "[PASS] Same-family --bypass CIDRs are batched cleanly"
else
    echo "[FAIL] --bypass CIDRs were not batched: $BATCH_BYPASS_OUT"
    exit 1
fi

# 43. Dual-stack TProxy warns when single-family --override-dns leaves loopback nameserver uncovered
if grep -Eq '^[[:space:]]*nameserver[[:space:]]+127\.' /etc/resolv.conf 2>/dev/null; then
    DUAL_DNS_WARN=$(./cproxy -D --mode tproxy --override-dns 2001:4860:4860::8888 -- ls 2>&1)
    if echo "$DUAL_DNS_WARN" | grep -q "IPv4 loopback DNS queries will bypass TProxy and LEAK"; then
        echo "[PASS] Dual-stack TProxy warns on uncovered IPv4 loopback DNS"
    else
        echo "[FAIL] Missing uncovered IPv4 loopback DNS warning: $DUAL_DNS_WARN"
        exit 1
    fi
fi

# 44. --clean --dry-run reports stale chains without removing them, and --clean removes them
if ! kill -0 4194303 2>/dev/null; then
    sudo iptables -w -t nat -N CP_RD_OUT_4194303
    CLEAN_DRY_OUT=$(sudo ./cproxy --clean --dry-run 2>&1)
    STILL_EXISTS=$(sudo iptables -w -t nat -S CP_RD_OUT_4194303 2>/dev/null || true)
    sudo ./cproxy --clean > /dev/null 2>&1
    AFTER_CLEAN=$(sudo iptables -w -t nat -S CP_RD_OUT_4194303 2>/dev/null || true)
    if echo "$CLEAN_DRY_OUT" | grep -q "\[DRY-RUN\] Would remove stale chain: CP_RD_OUT_4194303" && \
       [ -n "$STILL_EXISTS" ] && [ -z "$AFTER_CLEAN" ]; then
        echo "[PASS] --clean --dry-run previews stale cleanup without mutating state"
    else
        echo "[FAIL] --clean --dry-run check failed (out='$CLEAN_DRY_OUT', before='$STILL_EXISTS', after='$AFTER_CLEAN')"
        exit 1
    fi
fi

# 45. sudo -E preserves custom HOME while default sudo restores user's passwd HOME
ORIG_USER_HOME=$(getent passwd "$(id -un)" | cut -d: -f6)
DEFAULT_SUDO_HOME=$(sudo ./cproxy --mode direct -- sh -c 'echo "$HOME"')
PRESERVED_SUDO_HOME=$(HOME=/tmp/cproxy_sudo_e_home sudo --preserve-env=HOME ./cproxy --mode direct -- sh -c 'echo "$HOME"')
if [ "$DEFAULT_SUDO_HOME" = "$ORIG_USER_HOME" ] && [ "$PRESERVED_SUDO_HOME" = "/tmp/cproxy_sudo_e_home" ]; then
    echo "[PASS] Default sudo restores HOME while sudo -E preserves custom HOME"
else
    echo "[FAIL] sudo HOME handling check failed (default='$DEFAULT_SUDO_HOME', expected='$ORIG_USER_HOME', preserved='$PRESERVED_SUDO_HOME')"
    exit 1
fi

echo "All basic tests passed!"
