# cproxy-c

`cproxy-c` is a highly lightweight, zero-dependency C utility designed to transparently redirect network traffic of specific Linux processes using **cgroups** and **iptables/tproxy**.

## Why `cproxy-c`? (vs. Proxychains)

Traditional tools like `proxychains` rely on `LD_PRELOAD` to hook socket functions. This approach **completely fails** for statically linked binaries (e.g., Go, Rust) and complex multi-process applications.

`cproxy-c` solves this by using Linux kernel features (`cgroup` routing) to achieve **true network-layer transparent proxying**. If a process is launched by `cproxy-c`, **all of its traffic** (including statically linked binaries, DNS, and subprocesses) is intercepted at the kernel level.

### Key Advantages
*   **Robust Privilege Dropping:** Safely elevates to root to set up rules, then flawlessly drops privileges back to the original user (restoring `HOME`, `USER`, and supplementary groups like `docker`).
*   **Zero Dependencies:** Directly interacts with Linux system calls and iptables. No heavy build tooling required.
*   **Micro Footprint:** Compiled binary is **under 100KB**, perfect for embedded routers or resource-constrained containers.
*   **Sanitizer & Debugger Friendly:** Because it does not use `LD_PRELOAD` or inject any code into the target process's memory space, you can flawlessly run applications compiled with **Address Sanitizer (ASan)**, **Valgrind**, or under **GDB**. (Proxychains notoriously crashes ASan-instrumented binaries due to libc interception conflicts).

---

## Features

* **Redirect Mode:** Intercepts outbound TCP and REDIRECTs it to a local port. Defaults to IPv4 (dropping IPv6 to prevent leaks), and supports `-6` (`--ipv6-only`) for IPv6-only redirection.
* **TProxy Mode (Bidirectional-Safe):** Transparently proxies TCP and UDP outbound traffic (IPv4/IPv6) with optional DNS override. Through flow-directional Conntrack marking, inbound connections to server applications running inside the cgroup are preserved and bypassed, allowing you to proxy server processes safely!
* **IPv4 / IPv6 Single-Stack Modes:** Explicitly enforce single-stack routing with `-4` (`--ipv4-only`) or `-6` (`--ipv6-only`) to avoid dual-stack connection issues when local proxies bind only to `127.0.0.1` or `::1`, automatically blocking the unselected family to prevent IP leaks.
* **Direct (No-Proxy) Mode:** Bypass traffic proxying using `--mode direct` (or `--no-proxy`) while keeping all process supervision and sandbox features active: mount namespace overrides, DNS redirection (`--override-dns`), single-stack enforcement (`-4`/`-6`), and cgroup process tree termination.
* **Trace Mode:** Audits and logs application network activity in real time using the `iptables LOG` target.
* **Process Attaching:** Dynamically intercepts traffic of an already running process via `--pid`.
* **Namespace Isolation:** Bind mount custom files (`--hosts`, `--resolvconf`) or generic paths (`--mount src:dest`) to safely mock configs without altering the host.
* **Daemonization / Identity:** Strictly enforce privilege dropping to a specific user (`--user <username>`) and safely inject isolated environment variables (`--env KEY=VALUE`).
* **Bypass Rules:** Bypass specific IP ranges (e.g., LAN) to prevent routing loops.
* **Garbage Collection:** Auto-cleans orphaned cgroups and stale iptables rules (`--clean`).

---

## Installation

```bash
git clone https://github.com/icsfy/cproxy-c.git
cd cproxy-c
make
sudo make install
```

---

## Practical Usage Guide

`cproxy-c` is a routing wrapper. **It does not provide the proxy server itself.** You must run a proxy core (like Xray, V2Ray, Shadowsocks, or sing-box) listening on a local port.

### 1. Transparent Proxying (TCP & UDP) with Xray/V2Ray
If your Xray core is running locally with a `dokodemo-door` (or `tproxy`) inbound on port `1080`:

```bash
sudo ./cproxy --mode tproxy --port 1080 --override-dns 8.8.8.8 -- curl https://api.ipify.org
```
*Note: We highly recommend using `--override-dns` to prevent local DNS requests (e.g., to systemd-resolved) from bypassing the proxy and leaking your queries.*

### 2. Transparent Proxying with Gost (v3)
`gost` is an excellent, lightweight tunneling proxy. Start a Gost TProxy listener on port `1080`:
```bash
gost -L tproxy://:1080
```
Then route a process through it using `cproxy-c`:
```bash
sudo ./cproxy --mode tproxy --port 1080 --override-dns 8.8.8.8 -- curl https://api.ipify.org
```

### 3. Simple TCP Redirection
If your proxy core only supports simple REDIRECT (or you don't need UDP):
```bash
sudo ./cproxy --mode redirect --port 1080 --redirect-dns -- npm install
```
*Note: `--redirect-dns` redirects UDP and TCP port 53 traffic to `--dns-port` (defaulting to `--port`). If your TCP redirect proxy does not serve DNS on that port, pass `--dns-port <port>` to point at a local DNS listener or omit `--redirect-dns`.*

### 4. Single-Stack Proxying (IPv4 Only / IPv6 Only)
If your local proxy core (such as Shadowsocks or SSH dynamic port forwarding) only listens on `127.0.0.1`, or your upstream network only has IPv4, use `-4` (`--ipv4-only`) to avoid dual-stack `ECONNREFUSED` connection failures and automatically drop IPv6 to prevent leaks:
```bash
sudo ./cproxy -4 --mode tproxy --port 1080 -- curl https://api.ipify.org
```
Conversely, in pure IPv6 environments or with an IPv6-only listener on `[::1]:1080`, use `-6` (`--ipv6-only`):
```bash
sudo ./cproxy -6 --mode tproxy --port 1080 -- curl https://api64.ipify.org
```

### 5. Bypassing LAN / Localhost
Prevent routing loops by bypassing your proxy server's IP or local subnets (can be passed multiple times, or configured via the `CPROXY_BYPASS` environment variable when `--bypass` is omitted):
```bash
sudo ./cproxy --mode tproxy --port 1080 --bypass "192.168.0.0/16,10.0.0.0/8" -- <command>
```

### 6. Attaching to a Running Daemon (e.g., Docker)
Take over the traffic of a currently running process (for example, routing `dockerd`'s own image pulls through a proxy; see limitations below regarding spawned containers).
```bash
sudo ./cproxy --mode tproxy --port 1080 --pid $(pidof dockerd)
```
*(Warning: Existing established connections will not be proxied. Only new connections will be routed.)*

### 7. Namespace File Overrides & DNS Isolation
You can isolate the proxied process in a mount namespace and override specific files seamlessly. This is particularly useful for DNS isolation or mocking configurations without root modifications to the host system.
```bash
# Force the application to natively query 8.8.8.8 instead of the host's DNS
echo "nameserver 8.8.8.8" > my_resolv.conf
sudo ./cproxy --mode tproxy --resolvconf my_resolv.conf --hosts /dev/null -- curl http://local-domain

# Mock any generic file using the --mount flag (e.g., hiding machine-id) without proxying
sudo ./cproxy --mode direct --mount /dev/null:/etc/machine-id -- cat /etc/machine-id
```

### 8. Running Without a Proxy (`--mode direct` or `--no-proxy`)
If you do not want to route general traffic through a proxy, but want to use `cproxy-c`'s other capabilities (mount namespaces, single-stack blocking, DNS override, or process tree termination), use `--mode direct` or `--no-proxy`:

```bash
# Mock /etc/hosts or resolv.conf for tests without proxying:
sudo ./cproxy --no-proxy --hosts ./custom_hosts -- ./run_tests.sh

# Force IPv4-only (drop IPv6) without running a proxy:
sudo ./cproxy --mode direct -4 -- curl https://example.com

# Transparently override DNS resolution without proxying TCP/UDP:
# (Note: on hosts using a loopback stub resolver like systemd-resolved 127.0.0.53,
#  prefer --resolvconf instead of --override-dns in direct mode.)
sudo ./cproxy --mode direct --override-dns 1.1.1.1 -- ./my_app

# Run a daemon as a specific user with automatic cgroup child-process cleanup:
sudo ./cproxy --no-proxy --user nobody -- ./my_service
```

### 9. Cleaning up stale rules & Inspecting plans
If `cproxy-c` crashes unexpectedly, clean up orphaned iptables rules, policy routes, and cgroups (combine with `-D`/`--dry-run` to preview without modifying system state, or `-V`/`--verbose` on any command to inspect executed `iptables`/`ip` timings):
```bash
sudo ./cproxy --clean --dry-run
sudo ./cproxy --clean
```

---

## Environment Preservation (`sudo -E`) & Customization

Because `cproxy` requires `sudo`, user environment paths are often stripped. `cproxy` automatically restores `HOME`, `USER`, `LOGNAME`, and `XDG_RUNTIME_DIR`.

However, if your command relies on complex paths (like `nvm` node paths), you should use `sudo -E`:
```bash
sudo -E ./cproxy --mode redirect --port 1080 -- node script.js
```

If you want to inject a specific environment variable cleanly without using `sudo -E` (which leaks everything), use `--env`:
```bash
sudo ./cproxy --mode tproxy --env ALL_PROXY=socks5://127.0.0.1:1080 -- curl http://api.ipify.org
```

`cproxy-c` also automatically sets `CPROXY_ENV` inside the target process (`cproxy/<port>`, `cproxy/direct`, or `cproxy/trace`) so child shells, prompts, or scripts can detect active proxying.

---

## Daemonization & Background Services

When running `cproxy-c` from a Systemd service or an init script where `sudo` isn't used interactively, `cproxy-c` might run the target application as `root`. To strictly enforce that the application runs as an unprivileged user, use `--user`:

```bash
sudo ./cproxy --mode tproxy --user nobody --port 1080 -- /usr/bin/my_daemon
```

---

## SetUID Mode (Rootless Usage)

Instead of running `cproxy-c` via `sudo` (which strips environment variables and shell aliases), you can configure the binary with the `setuid` bit. This allows unprivileged users to execute it while it natively elevates to configure `iptables`, and then safely drops back to the exact unprivileged user to execute your application.

**Setup:**
```bash
sudo chown root:root cproxy
sudo chmod u+s cproxy
```

**Usage:**
Now you can use `cproxy-c` transparently without `sudo`. Your original environment (like `HOME`, `PATH`, shell functions, and `NODE_ENV`) and supplementary groups remain untouched:
```bash
./cproxy --mode tproxy --port 1080 -- curl http://api.ipify.org
```
*(Security note: in SetUID mode, `--mount`, `--user`, and `--clean` are disabled and require real root via `sudo`. Using `--hosts` or `--resolvconf` in SetUID mode automatically enables `PR_SET_NO_NEW_PRIVS` for the target process. Without mount overrides, `PR_SET_NO_NEW_PRIVS` is omitted so tools like `sudo` continue to work; on multi-user systems with untrusted local users, restrict SetUID execution to a trusted group via `chmod 4750` + `chgrp`.)*

---

## Architecture

```text
                  +--------------------------------+
                  |      cproxy Host Process       |
                  |  (Creates cgroup & iptables)   |
                  +---------------+----------------+
                                  |
                                  v (fork & drop privileges)
                  +---------------+----------------+
                  |         Target Process         |
                  |  (Runs in isolated cgroup)     |
                  +---------------+----------------+
                                  | (Outbound Traffic)
                                  v
                  +---------------+----------------+
                  |    Netfilter / iptables        |
                  |  (Matches cgroup -> Redirect)  |
                  +---------------+----------------+
                                  |
                                  v
                  +---------------+----------------+
                  |    Local Proxy Port (1080)     |
                  +--------------------------------+
```

---

## Security & Anonymity Limitations

`cproxy-c` is a highly convenient tool designed to transparently proxy applications for development, network accessibility, or bypass restrictions. However, due to the structural decoupling of process lifecycle, socket lifecycle, and packet generation in the Linux kernel, **it is NOT recommended as an anonymity tool (like Tor)**. Users requiring strict anonymity should use network namespaces (netns) or dedicated VMs.

1. **Subprocess Cgroup Escapes (e.g., Docker, Systemd)**: `cproxy-c` relies on Cgroup process trees. If you run a process that proactively manipulates its own Cgroups (e.g., `dockerd` spawning containers, or `systemctl` starting a service), the child processes are often moved to a completely different Cgroup by the daemon. Their traffic will **silently escape** the proxy. Attaching to `dockerd` will NOT proxy the containers it spawns!
2. **TCP RST & Orphan Socket Leak**: When a process exits or crashes, the kernel closes its sockets, transitioning them to orphan states (e.g. `TIME_WAIT`) and automatically sending TCP `FIN` or `RST` packets. At this stage, the cgroup context might be lost, causing these trailing packets to bypass the proxy and travel directly to the destination using your real IP, potentially leaking your identity to the target server.
3. **`--pid` Mode Initialization Gap**: Sockets are bound to a cgroup *only at the time of creation* (`sk_alloc`). If you attach `cproxy-c` to an already running process using `--pid`, its previously established connections and listening sockets will NOT be migrated and will bypass the proxy. Only newly created connections will be proxied.
4. **DNS Delegation (systemd-resolved)**: If an application delegates DNS resolution by connecting to a local stub resolver (e.g., `127.0.0.53:53`), proxying that request without providing an explicit `--override-dns` will result in a silent leak (where the host resolves it natively). Ensure you use `--override-dns` if you expect DNS traffic to remain strictly within the proxy tunnel.
