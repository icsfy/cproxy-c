#!/usr/bin/env python3
import argparse
import errno
import os
import socket
import struct
import sys
import threading

# Constants for socket options
SOL_IP = 0
IP_TRANSPARENT = 19
SO_ORIGINAL_DST = 80

def build_dns_response(query_data):
    """
    Builds a simple DNS response. Points A queries to 1.2.3.4 and
    AAAA queries to ::ffff:1.2.3.4 (IPv4-mapped IPv6).
    """
    if len(query_data) < 12: return b""

    tx_id = query_data[:2]
    idx = 12
    while idx < len(query_data) and query_data[idx] != 0:
        idx += query_data[idx] + 1
    if idx + 5 > len(query_data): return b""

    qtype = struct.unpack("!H", query_data[idx+1:idx+3])[0]
    question_section = query_data[12:idx+5]

    if qtype == 1: # A Record
        flags = b"\x81\x80"
        counts = b"\x00\x01\x00\x01\x00\x00\x00\x00"
        # Answer points to 1.2.3.4
        answer = b"\xc0\x0c" + b"\x00\x01\x00\x01" + b"\x00\x00\x00\x3c" + b"\x00\x04" + b"\x01\x02\x03\x04"
        return tx_id + flags + counts + question_section + answer
    elif qtype == 28: # AAAA Record
        flags = b"\x81\x80"
        counts = b"\x00\x01\x00\x01\x00\x00\x00\x00"
        # Answer points to ::ffff:1.2.3.4 (IPv4-mapped IPv6)
        answer = b"\xc0\x0c" + b"\x00\x1c\x00\x01" + b"\x00\x00\x00\x3c" + b"\x00\x10" + \
                 b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x01\x02\x03\x04"
        return tx_id + flags + counts + question_section + answer
    else: # Others: return "No error, 0 answers"
        flags = b"\x81\x80"
        counts = b"\x00\x01\x00\x00\x00\x00\x00\x00"
        return tx_id + flags + counts + question_section

def create_udp_socket(port, reuse_addr):
    """
    Creates and binds a UDP socket for DNS redirection.
    """
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        is_v6 = True
    except OSError as e:
        if e.errno != errno.EAFNOSUPPORT:
            raise
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        is_v6 = False

    try:
        if reuse_addr:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            # IP_RECVORIGDSTADDR = 20, IPV6_RECVORIGDSTADDR = 74
            s.setsockopt(socket.SOL_IP, 20, 1)
            s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
            if is_v6:
                s.setsockopt(socket.IPPROTO_IPV6, 74, 1)
                s.setsockopt(socket.IPPROTO_IPV6, IP_TRANSPARENT, 1)
        except OSError:
            pass
        s.bind(('::', port) if is_v6 else ('0.0.0.0', port))
        if not reuse_addr:
            # Enable SO_REUSEADDR after binding so bind() still rejects busy ports,
            # while serve_udp() can bind resp_s to orig_dst (e.g. 127.0.0.1:port in
            # redirect mode) so conntrack reverse-NATs non-loopback DNS replies.
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    except Exception:
        s.close()
        raise
    return s

def serve_udp(s, port):
    """
    Serves a bound UDP socket to test DNS redirection.
    """
    try:
        print(f"UDP server listening on port {port} (DNS Mock)...")
        while True:
            # We need enough space for IPv6 address in ancdata
            data, ancdata, msg_flags, addr = s.recvmsg(1024, socket.CMSG_SPACE(128))

            orig_dst = None
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if (cmsg_level == socket.SOL_IP and cmsg_type == 20):
                    # IPv4: family(2), port(2), addr(4), padding(8)
                    family, p, ip_raw = struct.unpack("!HH4s8x", cmsg_data)
                    orig_dst = (socket.inet_ntoa(ip_raw), p)
                elif (cmsg_level == socket.IPPROTO_IPV6 and cmsg_type == 74):
                    # IPv6: family(2), port(2), flowinfo(4), addr(16), scope_id(4)
                    family, p, flowinfo, ip_raw, scope_id = struct.unpack("!HH I 16s I", cmsg_data)
                    orig_dst = (socket.inet_ntop(socket.AF_INET6, ip_raw), p)

            print(f"Accepted DNS query from {addr}, original destination {orig_dst}")
            response = build_dns_response(data)
            if not response: continue

            if orig_dst:
                try:
                    # Spoof source address
                    is_ipv6 = ":" in orig_dst[0]
                    family = socket.AF_INET6 if is_ipv6 else socket.AF_INET

                    target_addr = addr
                    if not is_ipv6 and len(addr) == 4:
                        # Convert IPv6-mapped IPv4 to 2-tuple for AF_INET socket
                        host = addr[0]
                        if host.startswith("::ffff:"):
                            host = host[7:]
                        target_addr = (host, addr[1])
                    elif is_ipv6 and len(addr) == 2:
                        # Convert 2-tuple to 4-tuple for AF_INET6 socket (unlikely here but for completeness)
                        target_addr = (addr[0], addr[1], 0, 0)

                    with socket.socket(family, socket.SOCK_DGRAM) as resp_s:
                        resp_s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        if family == socket.AF_INET:
                            resp_s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
                        else:
                            resp_s.setsockopt(socket.IPPROTO_IPV6, IP_TRANSPARENT, 1)
                        resp_s.bind(orig_dst)
                        resp_s.sendto(response, target_addr)
                    continue
                except Exception as e:
                    print(f"Spoofing failed: {e}")

            s.sendto(response, addr)
    except Exception as e:
        print(f"UDP Server Error: {e}")

def build_http_response(tag):
    body = f"cproxy works! ({tag})".encode("utf-8")
    return (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        + body
    )

def create_tcp_socket(mode, port, reuse_addr):
    """
    Creates, binds, and starts listening on a TCP socket for the given mode.
    """
    if mode == "tproxy":
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            if reuse_addr:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
                s.setsockopt(socket.IPPROTO_IPV6, IP_TRANSPARENT, 1)
            except PermissionError:
                print("Error: IP_TRANSPARENT requires root privileges or CAP_NET_ADMIN.")
                sys.exit(1)
            s.bind(('::', port))
            s.listen(5)
        except Exception:
            s.close()
            raise
        return s
    elif mode == "redirect":
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            bind_addr = ('::', port)
        except OSError as e:
            if e.errno != errno.EAFNOSUPPORT:
                raise
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            bind_addr = ('0.0.0.0', port)
        try:
            if reuse_addr:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(bind_addr)
            s.listen(5)
        except Exception:
            s.close()
            raise
        return s
    else:
        raise ValueError(f"Unknown mode '{mode}'")

def bind_sockets(mode, requested_port, max_attempts=32):
    """
    Binds both TCP and UDP sockets to the same port.
    When requested_port is 0, asks the kernel for a free port and retries if
    the matching UDP port happens to be busy.
    """
    reuse_addr = (requested_port != 0)
    attempts = max_attempts if requested_port == 0 else 1
    rejected = []
    last_err = None
    try:
        for _ in range(attempts):
            tcp_sock = create_tcp_socket(mode, requested_port, reuse_addr)
            actual_port = tcp_sock.getsockname()[1]
            try:
                udp_sock = create_udp_socket(actual_port, reuse_addr)
                return tcp_sock, udp_sock, actual_port
            except OSError as e:
                last_err = e
                if requested_port != 0 or e.errno != errno.EADDRINUSE:
                    tcp_sock.close()
                    raise
                # Hold onto conflicted TCP sockets during retries so the kernel
                # does not reassign the same port before we finish picking one.
                rejected.append(tcp_sock)
        raise last_err
    finally:
        for s in rejected:
            s.close()

def write_port_file(port_file, port):
    tmp_path = f"{port_file}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="ascii") as f:
        f.write(f"{port}\n")
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, port_file)

def serve_tproxy(s, port, tag):
    """
    Serves a bound TProxy TCP socket for IPv4 and IPv6.
    """
    try:
        print(f"TProxy server listening on port {port} (tag={tag})...")
        response = build_http_response(tag)

        while True:
            conn, addr = s.accept()
            orig_dst = conn.getsockname()
            print(f"Accepted TProxy connection from {addr} to original destination {orig_dst}")
            conn.sendall(response)
            conn.close()
    except KeyboardInterrupt:
        print("\nStopping TProxy server...")
    except Exception as e:
        print(f"Error: {e}")

def serve_redirect(s, port, tag):
    """
    Serves a bound REDIRECT mode TCP socket.
    """
    try:
        print(f"Redirect server listening on port {port} (tag={tag})...")
        response = build_http_response(tag)

        while True:
            conn, addr = s.accept()
            orig_dst = None
            try:
                # IPv4 (including IPv4-mapped IPv6 sockets)
                dst = conn.getsockopt(SOL_IP, SO_ORIGINAL_DST, 16)
                srv_port, srv_ip = struct.unpack("!2xH4s8x", dst)
                orig_dst = (socket.inet_ntoa(srv_ip), srv_port)
            except Exception:
                try:
                    # Native IPv6 (IP6T_SO_ORIGINAL_DST = 80)
                    dst6 = conn.getsockopt(socket.IPPROTO_IPV6, SO_ORIGINAL_DST, 28)
                    srv_port, srv_ip6 = struct.unpack("!2xH4x16s4x", dst6)
                    orig_dst = (socket.inet_ntop(socket.AF_INET6, srv_ip6), srv_port)
                except Exception:
                    pass
            if orig_dst:
                print(f"Accepted Redirect connection from {addr} to original destination {orig_dst}")
            else:
                print(f"Accepted connection from {addr} (original destination unknown)")

            conn.sendall(response)
            conn.close()
    except KeyboardInterrupt:
        print("\nStopping Redirect server...")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Mock proxy server for cproxy e2e tests")
    parser.add_argument("mode", type=str.lower, choices=["tproxy", "redirect"])
    parser.add_argument("port", type=int, help="Port to bind (0 for kernel-assigned ephemeral port)")
    parser.add_argument("tag", nargs="?", default=None, help="Response tag (default: port:<actual_port>)")
    parser.add_argument("--port-file", dest="port_file", default=None,
                        help="Atomically write the bound port to this file once listening")
    args = parser.parse_args()

    if not (0 <= args.port <= 65535):
        parser.error("port must be between 0 and 65535")

    try:
        tcp_sock, udp_sock, actual_port = bind_sockets(args.mode, args.port)
    except OSError as e:
        print(f"Error binding sockets: {e}")
        sys.exit(1)

    tag = args.tag if args.tag is not None else f"port:{actual_port}"

    udp_thread = threading.Thread(target=serve_udp, args=(udp_sock, actual_port), daemon=True)
    udp_thread.start()

    if args.port_file:
        write_port_file(args.port_file, actual_port)

    if args.mode == "tproxy":
        serve_tproxy(tcp_sock, actual_port, tag)
    else:
        serve_redirect(tcp_sock, actual_port, tag)
