#!/bin/bash

# Configuration
# Use a dummy IP that doesn't exist but will be intercepted by our mock DNS/Proxy
TEST_URL="http://10.254.254.254"
TEST_URL_V6="http://[fc00::1]"
WORK_DIR=$(mktemp -d /tmp/cproxy_e2e.XXXXXX)

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

# Use printf with \r to ensure alignment even if terminal state is messy
log_info() { printf "\r${GREEN}[INFO]${NC} %s\n" "$1"; }
log_error() { printf "\r${RED}[ERROR]${NC} %s\n" "$1"; }

wait_for_port_file() {
    local port_file=$1
    local pid=$2
    local port=""
    for i in {1..50}; do
        if [ -s "$port_file" ]; then
            port=$(cat "$port_file" 2>/dev/null || true)
            if [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ]; then
                echo "$port"
                return 0
            fi
        fi
        if [ -n "$pid" ] && [ -r "/proc/$pid/status" ] && grep -q '^State:[[:space:]]*Z' "/proc/$pid/status" 2>/dev/null; then
            return 1
        fi
        sleep 0.1
    done
    return 1
}

BASELINE_RULES_V4=$(ip rule show 2>/dev/null || true)
BASELINE_RULES_V6=$(ip -6 rule show 2>/dev/null || true)

assert_clean_state() {
    local label=$1
    local leaked_chains=""
    for tbl in nat mangle raw filter; do
        local c4 c6
        c4=$(sudo iptables -w -t "$tbl" -S 2>/dev/null | grep -E '^-N CP_' || true)
        c6=$(sudo ip6tables -w -t "$tbl" -S 2>/dev/null | grep -E '^-N CP6_' || true)
        [ -n "$c4" ] && leaked_chains+="$tbl(v4): $c4"$'\n'
        [ -n "$c6" ] && leaked_chains+="$tbl(v6): $c6"$'\n'
    done
    local leaked_cgroups
    leaked_cgroups=$(find /sys/fs/cgroup -maxdepth 6 -type d -name 'cproxy-*' 2>/dev/null || true)
    local cur_rules_v4 cur_rules_v6 leaked_rules=""
    cur_rules_v4=$(ip rule show 2>/dev/null || true)
    cur_rules_v6=$(ip -6 rule show 2>/dev/null || true)
    [ "$cur_rules_v4" != "$BASELINE_RULES_V4" ] && leaked_rules+="v4 rules changed:"$'\n'"$cur_rules_v4"$'\n'
    [ "$cur_rules_v6" != "$BASELINE_RULES_V6" ] && leaked_rules+="v6 rules changed:"$'\n'"$cur_rules_v6"$'\n'

    if [ -n "$leaked_chains" ] || [ -n "$leaked_cgroups" ] || [ -n "$leaked_rules" ]; then
        log_error "FAIL: Leaked resources detected after $label"
        [ -n "$leaked_chains" ] && echo "Leaked chains:" && echo "$leaked_chains"
        [ -n "$leaked_cgroups" ] && echo "Leaked cgroups:" && echo "$leaked_cgroups"
        [ -n "$leaked_rules" ] && echo "Leaked ip rules:" && echo "$leaked_rules"
        exit 1
    fi
}

cleanup_test() {
    log_info "Cleaning up..."
    [ -n "$PROXY_PID" ] && sudo kill -- -$PROXY_PID 2>/dev/null
    [ -n "$SERVER_PID" ] && sudo kill -- -$SERVER_PID 2>/dev/null
    [ -n "$INNER_PROXY_PID" ] && sudo kill -- -$INNER_PROXY_PID 2>/dev/null
    [ -n "$DIRECT_SERVER_PID" ] && kill -- -$DIRECT_SERVER_PID 2>/dev/null
    [ -n "$ATTACH_HELPER_PID" ] && kill "$ATTACH_HELPER_PID" 2>/dev/null
    [ -n "$ATTACH_CPROXY_PID" ] && sudo kill "$ATTACH_CPROXY_PID" 2>/dev/null
    [ -n "$TERM_CPROXY_PID" ] && sudo kill -9 "$TERM_CPROXY_PID" 2>/dev/null
    sudo pkill -f test_proxy.py 2>/dev/null || true
    sudo ./cproxy --clean > /dev/null 2>&1 || true
    sudo rm -rf "$WORK_DIR"
}

trap cleanup_test EXIT

run_test() {
    local mode=$1
    log_info "Testing mode: $mode"

    # Start proxy server in background on a kernel-assigned port with distinct 'outer' tag
    sudo rm -f "$WORK_DIR/proxy.log" "$WORK_DIR/proxy.port"
    setsid sudo python3 -u test_proxy.py "$mode" 0 outer --port-file "$WORK_DIR/proxy.port" > "$WORK_DIR/proxy.log" 2>&1 &
    PROXY_PID=$!

    # Wait for proxy to bind and report its port
    PROXY_PORT=$(wait_for_port_file "$WORK_DIR/proxy.port" "$PROXY_PID") || {
        log_error "Proxy server failed to start"
        cat "$WORK_DIR/proxy.log"
        exit 1
    }
    log_info "Mock $mode proxy listening on ephemeral port $PROXY_PORT"

    # 1. Basic TCP Redirection Test
    log_info "Testing basic TCP redirection..."
    OUTPUT=$(sudo ./cproxy --mode "$mode" --port $PROXY_PORT -- curl -s -m 5 $TEST_URL)

    if [[ "$OUTPUT" == *"cproxy works! (outer)"* ]]; then
        log_info "PASS: $mode mode TCP works correctly"
    else
        log_error "FAIL: $mode mode TCP failed"
        echo "Output: $OUTPUT"
        exit 1
    fi
    assert_clean_state "$mode basic TCP"

    # 1b. IPv4-only (-4) Redirection Test
    log_info "Testing -4 (IPv4-only) mode..."
    OUTPUT=$(sudo ./cproxy -4 --mode "$mode" --port $PROXY_PORT -- curl -s -m 5 $TEST_URL)
    if [[ "$OUTPUT" == *"cproxy works! (outer)"* ]]; then
        log_info "PASS: $mode mode with -4 works correctly"
    else
        log_error "FAIL: $mode mode with -4 failed"
        echo "Output: $OUTPUT"
        exit 1
    fi

    # 2. DNS + TCP Test
    log_info "Testing DNS + TCP redirection..."
    local dns_flag=""
    if [[ "$mode" == "redirect" ]]; then
        dns_flag="--redirect-dns"
    elif [[ "$mode" == "tproxy" ]]; then
        dns_flag="--override-dns 1.1.1.1"
    fi

    # Our DNS mock resolves everything to 1.2.3.4 (or mapped v6), then TCP redirection kicks in
    OUTPUT=$(sudo ./cproxy --mode "$mode" --port $PROXY_PORT $dns_flag -- curl -v -s -m 5 http://cproxy.test 2>&1)

    if [[ "$OUTPUT" == *"cproxy works! (outer)"* ]]; then
        log_info "PASS: $mode mode DNS + TCP redirection works"
    else
        log_error "FAIL: $mode mode DNS + TCP redirection failed"
        echo "Output: $OUTPUT"
        exit 1
    fi

    if [[ "$mode" == "redirect" ]]; then
        log_info "Testing redirect DNS + TCP with non-loopback nameserver..."
        printf 'nameserver 1.1.1.1\n' > "$WORK_DIR/nonloopback_resolv.conf"
        OUTPUT=$(sudo ./cproxy --mode "$mode" --port "$PROXY_PORT" --redirect-dns --resolvconf "$WORK_DIR/nonloopback_resolv.conf" -- curl -v -s -m 5 http://cproxy.test 2>&1)
        if [[ "$OUTPUT" == *"cproxy works! (outer)"* ]]; then
            log_info "PASS: $mode mode DNS + TCP works with non-loopback nameserver"
        else
            log_error "FAIL: $mode mode DNS + TCP failed with non-loopback nameserver"
            echo "Output: $OUTPUT"
            exit 1
        fi
    fi

    # 3. Privilege Drop Verification
    log_info "Verifying privilege dropping..."
    # Check if 'whoami' returns the original user, not root
    EXPECTED_USER=$(id -un)
    ACTUAL_USER=$(sudo ./cproxy --mode "$mode" --port $PROXY_PORT -- whoami)
    if [[ "$ACTUAL_USER" == "$EXPECTED_USER" ]]; then
        log_info "PASS: Privilege dropped correctly to $ACTUAL_USER"
    else
        log_error "FAIL: Privilege NOT dropped correctly. Got: $ACTUAL_USER, Expected: $EXPECTED_USER"
        exit 1
    fi

    # 4. IPv6 Test (TProxy dual-stack and Redirect -6)
    log_info "Testing IPv6 redirection..."
    if ip -6 route show | grep -q "default\|::/0"; then
        local v6_flags=""
        [[ "$mode" == "redirect" ]] && v6_flags="-6"
        OUTPUT=$(sudo ./cproxy $v6_flags --mode "$mode" --port $PROXY_PORT -- curl -g -s -m 5 $TEST_URL_V6)
        if [[ "$OUTPUT" == *"cproxy works! (outer)"* ]]; then
            log_info "PASS: $mode mode IPv6 works"
        else
            log_error "FAIL: $mode mode IPv6 failed"
            echo "Output: $OUTPUT"
            exit 1
        fi
    else
        log_info "Skipping IPv6 test: No IPv6 default route found"
    fi

    # 5. Inbound Connection (Server) Test
    log_info "Testing inbound connection bypass (Server Mode)..."
    rm -f "$WORK_DIR/server.port"
    cat << 'EOF' > "$WORK_DIR/test_server.py"
import os, socket, sys
port_file = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(('127.0.0.1', 0))
s.listen(1)
tmp = f"{port_file}.tmp.{os.getpid()}"
with open(tmp, "w", encoding="ascii") as f:
    f.write(f"{s.getsockname()[1]}\n")
os.chmod(tmp, 0o644)
os.replace(tmp, port_file)
while True:
    try:
        conn, addr = s.accept()
        conn.sendall(b"HTTP/1.1 200 OK\r\n\r\ninbound works!")
        conn.close()
    except Exception:
        break
EOF
    # Run the server under cproxy
    setsid sudo ./cproxy --mode "$mode" --port "$PROXY_PORT" -- python3 "$WORK_DIR/test_server.py" "$WORK_DIR/server.port" > /dev/null 2>&1 &
    SERVER_PID=$!

    SERVER_PORT=$(wait_for_port_file "$WORK_DIR/server.port" "$SERVER_PID") || {
        log_error "Test server failed to start"
        sudo kill -- -$SERVER_PID 2>/dev/null
        exit 1
    }

    # Test from outside
    OUTPUT=$(curl -s -m 5 http://127.0.0.1:$SERVER_PORT)

    if [[ "$OUTPUT" == *"inbound works!"* ]]; then
        log_info "PASS: $mode mode allows inbound connections"
    else
        log_error "FAIL: $mode mode inbound connection failed"
        echo "Output: $OUTPUT"
        sudo kill -- -$SERVER_PID 2>/dev/null
        exit 1
    fi
    sudo kill -- -$SERVER_PID 2>/dev/null
    wait $SERVER_PID 2>/dev/null
    SERVER_PID=""
    rm -f "$WORK_DIR/test_server.py" "$WORK_DIR/server.port"

    # 6. Proxy Chaining (Nested cproxy) Test - verify INNER proxy intercepts, not outer!
    log_info "Testing proxy chaining (nested cproxy)..."
    sudo rm -f "$WORK_DIR/proxy_inner.log" "$WORK_DIR/proxy_inner.port"
    setsid sudo python3 -u test_proxy.py "$mode" 0 inner --port-file "$WORK_DIR/proxy_inner.port" > "$WORK_DIR/proxy_inner.log" 2>&1 &
    INNER_PROXY_PID=$!
    INNER_PORT=$(wait_for_port_file "$WORK_DIR/proxy_inner.port" "$INNER_PROXY_PID") || {
        log_error "Inner proxy failed to start"
        cat "$WORK_DIR/proxy_inner.log"
        exit 1
    }

    # Run nested: curl -> inner_cproxy -> outer_cproxy. The inner rule MUST intercept first.
    OUTPUT=$(sudo ./cproxy --mode "$mode" --port $PROXY_PORT -- sudo ./cproxy --mode "$mode" --port $INNER_PORT -- curl -s -m 5 $TEST_URL)

    if [[ "$OUTPUT" == *"cproxy works! (inner)"* ]]; then
        log_info "PASS: $mode mode proxy chaining routes to inner proxy"
    else
        log_error "FAIL: $mode mode proxy chaining failed (expected inner proxy)"
        echo "Output: $OUTPUT"
        exit 1
    fi

    sudo kill -- -$INNER_PROXY_PID 2>/dev/null
    wait $INNER_PROXY_PID 2>/dev/null
    INNER_PROXY_PID=""

    # 7. --bypass Verification Test (bypassed IP must NOT reach proxy)
    log_info "Testing --bypass exclusion..."
    OUTPUT=$(sudo ./cproxy --mode "$mode" --port $PROXY_PORT --bypass 10.254.254.254 -- curl -s -m 1 $TEST_URL 2>&1 || true)
    if [[ "$OUTPUT" != *"cproxy works!"* ]]; then
        log_info "PASS: $mode mode --bypass excludes specified destination from proxy"
    else
        log_error "FAIL: $mode mode --bypass still proxied excluded IP"
        echo "Output: $OUTPUT"
        exit 1
    fi

    # Kill proxy for next test
    sudo kill -- -$PROXY_PID 2>/dev/null
    wait $PROXY_PID 2>/dev/null
    PROXY_PID=""
    PROXY_PORT=""
    assert_clean_state "$mode mode suite"
    sleep 0.2
}

# Build if needed
if [ ! -f ./cproxy ]; then
    make
fi

# Run tests
run_test "redirect"
run_test "tproxy"

# Test --hosts mount namespace with --mode direct
log_info "Testing custom --hosts mount isolation in direct mode..."
cat << 'EOF' > "$WORK_DIR/custom_hosts.test"
127.0.2.2 my-dummy-domain.local
EOF
OUTPUT=$(sudo ./cproxy --mode direct --hosts "$WORK_DIR/custom_hosts.test" -- curl -v -s -m 2 http://my-dummy-domain.local 2>&1)
if echo "$OUTPUT" | grep -q "Trying 127.0.2.2"; then
    log_info "PASS: --hosts custom file mounted and respected successfully in direct mode"
else
    log_error "FAIL: --hosts custom file mount failed"
    echo "Output: $OUTPUT"
    exit 1
fi

# Test --resolvconf mount namespace with --no-proxy
log_info "Testing custom --resolvconf mount isolation with --no-proxy..."
cat << 'EOF' > "$WORK_DIR/custom_resolv.test"
nameserver 127.0.2.3
EOF
OUTPUT=$(sudo ./cproxy --no-proxy --resolvconf "$WORK_DIR/custom_resolv.test" -- cat /etc/resolv.conf)
if echo "$OUTPUT" | grep -q "nameserver 127.0.2.3"; then
    log_info "PASS: --resolvconf custom file mounted and respected successfully with --no-proxy"
else
    log_error "FAIL: --resolvconf custom file mount failed"
    echo "Output: $OUTPUT"
    exit 1
fi

# Test --mount generic namespace in direct mode
log_info "Testing generic --mount isolation in direct mode..."
cat << 'EOF' > "$WORK_DIR/dummy_config.test"
{ "mocked": true }
EOF
OUTPUT=$(sudo ./cproxy --mode direct --mount "$WORK_DIR/dummy_config.test:/etc/timezone" -- cat /etc/timezone)
if echo "$OUTPUT" | grep -q "mocked"; then
    log_info "PASS: --mount custom generic file mounted and respected successfully in direct mode"
else
    log_error "FAIL: --mount custom generic file mount failed"
    echo "Output: $OUTPUT"
    exit 1
fi

# Test direct TCP connectivity (without running any proxy)
log_info "Testing direct outbound connection without proxy..."
rm -f "$WORK_DIR/direct.port"
cat << 'EOF' > "$WORK_DIR/test_direct_server.py"
import os, socket, sys
port_file = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(('127.0.0.1', 0))
s.listen(1)
tmp = f"{port_file}.tmp.{os.getpid()}"
with open(tmp, "w", encoding="ascii") as f:
    f.write(f"{s.getsockname()[1]}\n")
os.chmod(tmp, 0o644)
os.replace(tmp, port_file)
while True:
    try:
        conn, addr = s.accept()
        conn.sendall(b"HTTP/1.1 200 OK\r\n\r\ndirect connection works!")
        conn.close()
    except Exception:
        break
EOF
setsid python3 "$WORK_DIR/test_direct_server.py" "$WORK_DIR/direct.port" > /dev/null 2>&1 &
DIRECT_SERVER_PID=$!
DIRECT_PORT=$(wait_for_port_file "$WORK_DIR/direct.port" "$DIRECT_SERVER_PID") || {
    log_error "Direct test server failed to start"
    kill -- -$DIRECT_SERVER_PID 2>/dev/null
    exit 1
}

OUTPUT=$(sudo ./cproxy --mode direct -- curl -s -m 5 http://127.0.0.1:$DIRECT_PORT)
if [[ "$OUTPUT" == *"direct connection works!"* ]]; then
    log_info "PASS: direct mode connects directly without proxy"
else
    log_error "FAIL: direct mode connection failed"
    echo "Output: $OUTPUT"
    kill -- -$DIRECT_SERVER_PID 2>/dev/null
    exit 1
fi
kill -- -$DIRECT_SERVER_PID 2>/dev/null
wait $DIRECT_SERVER_PID 2>/dev/null
DIRECT_SERVER_PID=""

# Test --pid attach mode live (proxy new connections, clean detach, restore original cgroup)
log_info "Testing --pid attach mode and clean cgroup restoration..."
sudo rm -f "$WORK_DIR/proxy_attach.log" "$WORK_DIR/proxy_attach.port"
setsid sudo python3 -u test_proxy.py redirect 0 attach-test --port-file "$WORK_DIR/proxy_attach.port" > "$WORK_DIR/proxy_attach.log" 2>&1 &
PROXY_PID=$!
PROXY_PORT=$(wait_for_port_file "$WORK_DIR/proxy_attach.port" "$PROXY_PID") || {
    log_error "Attach test proxy failed to start"
    cat "$WORK_DIR/proxy_attach.log"
    exit 1
}

cat << 'EOF' > "$WORK_DIR/attach_helper.py"
import os, signal, sys, time, urllib.request

out_path = sys.argv[1]
done = False

def on_usr1(signum, frame):
    global done
    try:
        with urllib.request.urlopen("http://10.254.254.254", timeout=5) as resp:
            data = resp.read().decode("utf-8", errors="replace")
    except Exception as e:
        data = f"ERR:{e}"
    with open(out_path, "w") as f:
        f.write(data)
    done = True

signal.signal(signal.SIGUSR1, on_usr1)
while True:
    time.sleep(0.05)
EOF

python3 "$WORK_DIR/attach_helper.py" "$WORK_DIR/attach_result.txt" &
ATTACH_HELPER_PID=$!
sleep 0.2
ORIG_HELPER_CG=$(cat "/proc/$ATTACH_HELPER_PID/cgroup")

sudo ./cproxy --mode redirect --port $PROXY_PORT --pid "$ATTACH_HELPER_PID" > /dev/null 2>&1 &
ATTACH_CPROXY_PID=$!

# Wait for helper to be moved into cproxy-* cgroup
ATTACHED=0
for i in {1..50}; do
    if grep -q "cproxy-" "/proc/$ATTACH_HELPER_PID/cgroup" 2>/dev/null; then
        ATTACHED=1
        break
    fi
    sleep 0.1
done
if [ $ATTACHED -ne 1 ]; then
    log_error "FAIL: Target process was not moved into cproxy cgroup in --pid mode"
    exit 1
fi

# Rules are installed before the PID enters the cgroup, so new connections are
# proxied immediately without needing a post-attach sleep.
kill -USR1 "$ATTACH_HELPER_PID"
for i in {1..50}; do
    [ -s "$WORK_DIR/attach_result.txt" ] && break
    sleep 0.1
done
ATTACH_OUT=$(cat "$WORK_DIR/attach_result.txt" 2>/dev/null || true)
if [[ "$ATTACH_OUT" == *"cproxy works! (attach-test)"* ]]; then
    log_info "PASS: --pid attach mode proxies new connections"
else
    log_error "FAIL: --pid attach mode did not proxy connection: $ATTACH_OUT"
    exit 1
fi

# Send SIGTERM to the exact cproxy instance PID (from target's cgroup path)
ACTUAL_ATTACH_PID=$(sed -n 's|.*/cproxy-\([0-9]*\)$|\1|p' "/proc/$ATTACH_HELPER_PID/cgroup" 2>/dev/null || true)
if [ -n "$ACTUAL_ATTACH_PID" ]; then
    sudo kill -TERM "$ACTUAL_ATTACH_PID"
else
    sudo kill -TERM "$ATTACH_CPROXY_PID"
fi
wait "$ATTACH_CPROXY_PID" 2>/dev/null
ATTACH_RC=$?
ATTACH_CPROXY_PID=""

RESTORED_HELPER_CG=$(cat "/proc/$ATTACH_HELPER_PID/cgroup" 2>/dev/null || true)
if kill -0 "$ATTACH_HELPER_PID" 2>/dev/null && [ "$RESTORED_HELPER_CG" = "$ORIG_HELPER_CG" ] && [ $ATTACH_RC -eq 143 ]; then
    log_info "PASS: --pid attach mode restores cgroup, keeps target alive, and exits 143 on SIGTERM"
else
    log_error "FAIL: --pid detach failed (rc=$ATTACH_RC, orig='$ORIG_HELPER_CG', restored='$RESTORED_HELPER_CG')"
    exit 1
fi

# Verify --clean recovers cleanly when an attached cproxy crashes (SIGKILL) while target stays alive
log_info "Testing --clean recovery after SIGKILL of attached cproxy..."
sudo ./cproxy --mode redirect --port $PROXY_PORT --pid "$ATTACH_HELPER_PID" > /dev/null 2>&1 &
ATTACH_CPROXY_PID=$!
ATTACHED=0
for i in {1..50}; do
    if grep -q "cproxy-" "/proc/$ATTACH_HELPER_PID/cgroup" 2>/dev/null; then
        ATTACHED=1
        break
    fi
    sleep 0.1
done
if [ $ATTACHED -ne 1 ]; then
    log_error "FAIL: Target process was not attached before SIGKILL recovery test"
    exit 1
fi
sleep 0.2
CRASH_CPROXY_PID=$(sed -n 's|.*/cproxy-\([0-9]*\)$|\1|p' "/proc/$ATTACH_HELPER_PID/cgroup" 2>/dev/null || true)
sudo kill -9 "$CRASH_CPROXY_PID"
wait "$ATTACH_CPROXY_PID" 2>/dev/null || true
ATTACH_CPROXY_PID=""

sudo ./cproxy --clean > /dev/null 2>&1
RECOVERED_CG=$(cat "/proc/$ATTACH_HELPER_PID/cgroup" 2>/dev/null || true)
if kill -0 "$ATTACH_HELPER_PID" 2>/dev/null && [ "$RECOVERED_CG" = "$ORIG_HELPER_CG" ]; then
    log_info "PASS: --clean recovers crashed attach cgroup/rules without killing target process"
else
    log_error "FAIL: --clean did not restore crashed attach target (orig='$ORIG_HELPER_CG', recovered='$RECOVERED_CG')"
    exit 1
fi

kill "$ATTACH_HELPER_PID" 2>/dev/null
wait "$ATTACH_HELPER_PID" 2>/dev/null
ATTACH_HELPER_PID=""

sudo kill -- -$PROXY_PID 2>/dev/null
wait $PROXY_PID 2>/dev/null
PROXY_PID=""
PROXY_PORT=""
assert_clean_state "--pid attach & crash recovery"

# Test SIGTERM clean shutdown in spawn mode
log_info "Testing SIGTERM clean shutdown in spawn mode..."
sudo ./cproxy --mode redirect -- sleep 30 > /dev/null 2>&1 &
TERM_CPROXY_PID=$!
sleep 0.4
ACTUAL_TERM_PID=$(pgrep -P "$TERM_CPROXY_PID" 2>/dev/null | head -n 1 || true)
if [ -n "$ACTUAL_TERM_PID" ]; then
    sudo kill -TERM "$ACTUAL_TERM_PID"
else
    sudo kill -TERM "$TERM_CPROXY_PID"
fi
wait "$TERM_CPROXY_PID" 2>/dev/null
TERM_RC=$?
TERM_CPROXY_PID=""
if [ $TERM_RC -eq 143 ]; then
    log_info "PASS: SIGTERM in spawn mode cleanly terminates child and exits 143"
else
    log_error "FAIL: Expected exit code 143 on SIGTERM in spawn mode, got $TERM_RC"
    exit 1
fi
assert_clean_state "SIGTERM spawn shutdown"

# Test --mode trace -4 live execution and cleanup
log_info "Testing --mode trace -4 live execution..."
if sudo ./cproxy --mode trace -4 -- true; then
    log_info "PASS: --mode trace -4 executes and cleans up cleanly"
else
    log_error "FAIL: --mode trace -4 failed"
    exit 1
fi
assert_clean_state "trace -4 mode"

# Test startup SIGINT race in spawn mode (Ctrl+C delivered while netfilter setup is still running)
log_info "Testing startup SIGINT handling during spawn setup..."
SIGINT_RESULT=$(sudo python3 - "$WORK_DIR/sigint_startup.log" << 'EOF'
import os, signal, subprocess, sys, time

log_path = sys.argv[1]
bypass = ",".join(f"10.99.{i // 256}.{i % 256}" for i in range(600))
with open(log_path, "w") as lf:
    p = subprocess.Popen(
        ["./cproxy", "--mode", "tproxy", "--port", "1080", "--override-dns", "1.1.1.1", "--bypass", bypass, "--", "sleep", "30"],
        stdout=lf,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    time.sleep(0.015)
    os.killpg(p.pid, signal.SIGINT)
    rc = p.wait(timeout=10)
print(rc)
EOF
)
SIGINT_ERR=$(grep -E "Failed to add PID to cgroup|Child sync pipe write failed" "$WORK_DIR/sigint_startup.log" || true)
if [ "$SIGINT_RESULT" = "130" ] && [ -z "$SIGINT_ERR" ]; then
    log_info "PASS: Startup SIGINT in spawn mode exits cleanly with 130 and no spurious errors"
else
    log_error "FAIL: Startup SIGINT check failed (rc=$SIGINT_RESULT, log='$(cat "$WORK_DIR/sigint_startup.log")')"
    exit 1
fi
assert_clean_state "startup SIGINT spawn shutdown"

# Test SIGTERM propagation to cgroup grandchildren inside a shell wrapper script
log_info "Testing graceful SIGTERM propagation to wrapped cgroup descendants..."
GRANDCHILD_TERM_OUT=$(sudo python3 - << 'EOF'
import signal, subprocess

p = subprocess.Popen(
    [
        "./cproxy", "--mode", "direct", "--",
        "bash", "-c",
        "python3 -c 'import signal,sys,time; signal.signal(signal.SIGTERM, lambda *a: (print(\"GRANDCHILD_GRACEFUL_TERM\", flush=True), sys.exit(0))); print(\"READY\", flush=True); time.sleep(30)'; echo AFTER"
    ],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)
ready = p.stdout.readline().strip()
p.send_signal(signal.SIGTERM)
out, err = p.communicate(timeout=10)
print(f"ready={ready}|rc={p.returncode}|out={out.strip()}")
EOF
)
if [[ "$GRANDCHILD_TERM_OUT" == *"ready=READY|"* ]] && [[ "$GRANDCHILD_TERM_OUT" == *"out=GRANDCHILD_GRACEFUL_TERM"* ]]; then
    log_info "PASS: SIGTERM propagates gracefully to cgroup descendants before SIGKILL"
else
    log_error "FAIL: Grandchild did not receive graceful SIGTERM ($GRANDCHILD_TERM_OUT)"
    exit 1
fi
assert_clean_state "SIGTERM grandchild propagation"

# Test startup SIGINT in --pid attach mode (clean 130 exit, no spurious [ERROR] logs)
log_info "Testing startup SIGINT handling during --pid attach setup..."
sleep 30 &
ATTACH_HELPER_PID=$!
ATTACH_SIGINT_RC=$(sudo python3 - "$ATTACH_HELPER_PID" "$WORK_DIR/sigint_attach.log" << 'EOF'
import os, signal, subprocess, sys, time

target_pid, log_path = sys.argv[1], sys.argv[2]
bypass = ",".join(f"10.98.{i // 256}.{i % 256}" for i in range(600))
with open(log_path, "w") as lf:
    p = subprocess.Popen(
        ["./cproxy", "--mode", "tproxy", "--port", "1080", "--override-dns", "1.1.1.1", "--bypass", bypass, "--pid", target_pid],
        stdout=lf,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    time.sleep(0.015)
    os.killpg(p.pid, signal.SIGINT)
    rc = p.wait(timeout=10)
print(rc)
EOF
)
ATTACH_SIGINT_ERR=$(grep -F "[ERROR]" "$WORK_DIR/sigint_attach.log" || true)
kill "$ATTACH_HELPER_PID" 2>/dev/null || true
wait "$ATTACH_HELPER_PID" 2>/dev/null || true
ATTACH_HELPER_PID=""
if [ "$ATTACH_SIGINT_RC" = "130" ] && [ -z "$ATTACH_SIGINT_ERR" ]; then
    log_info "PASS: Startup SIGINT in --pid attach mode exits cleanly with 130 and no [ERROR] logs"
else
    log_error "FAIL: Startup SIGINT in --pid attach mode failed (rc=$ATTACH_SIGINT_RC, log='$(cat "$WORK_DIR/sigint_attach.log")')"
    exit 1
fi
assert_clean_state "startup SIGINT attach shutdown"

log_info "All end-to-end tests passed successfully!"
