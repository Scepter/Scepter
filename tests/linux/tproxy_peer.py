#!/usr/bin/env python3
"""tproxy 端到端测试（tests/linux/tproxy.sh）用的服务端和客户端，只用标准库（Python 3.9 起）。

服务端（在"远端"命名空间里跑）：
  serve                       TCP 8080/7777、UDP 9090 回"对端地址"，53 端口回答 remote.test 的 A 记录
客户端，成功时退出码 0，否则打印原因、退出码 1：
  tcp HOST PORT WANT          连上后读到的对端地址（读到 EOF）要是 WANT
  tcp-reset HOST PORT         连接被重置（RST），读不到数据
  tcp-closed HOST PORT        连上后对方直接关闭（EOF），读不到数据
  tcp-timeout HOST PORT       连接超时（包被丢掉），不能被拒绝、不能连上
  udp HOST PORT WANT          connect 过的 UDP socket（只收 HOST:PORT 发来的）收到的对端地址要是 WANT
  dns SERVER NAME             向 SERVER:53 查 NAME 的 A 记录（connect 过的 socket：回包源地址要对），打印地址
"""

import socket
import struct
import sys
import threading

TIMEOUT = 3


def family(host):
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def unmap(host):
    return host[7:] if host.startswith("::ffff:") else host


def serve_tcp(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port))
    s.listen(64)
    while True:
        conn, peer = s.accept()
        try:
            conn.sendall(unmap(peer[0]).encode())
        except OSError:
            pass
        finally:
            conn.close()


def serve_udp(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port))
    while True:
        try:
            _, peer = s.recvfrom(2048)
            s.sendto(unmap(peer[0]).encode(), peer)
        except OSError:
            pass


def serve_dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("198.51.100.53", 53))
    while True:
        query, peer = s.recvfrom(2048)
        try:
            s.sendto(answer(query), peer)
        except (OSError, IndexError, struct.error):
            pass


def answer(query):
    txid, _flags, qd = struct.unpack("!HHH", query[:6])
    end = 12
    while query[end] != 0:
        end += query[end] + 1
    question = query[12 : end + 5]
    qtype = struct.unpack("!H", query[end + 1 : end + 3])[0]
    answers, count = b"", 0
    if decode_name(query[12 : end + 1]) == "remote.test" and qtype == 1:
        answers = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("198.51.100.2")
        count = 1
    return struct.pack("!HHHHHH", txid, 0x8180, qd, count, 0, 0) + question + answers


def decode_name(raw):
    labels, i = [], 0
    while raw[i] != 0:
        n = raw[i]
        labels.append(raw[i + 1 : i + 1 + n].decode())
        i += n + 1
    return ".".join(labels)


def encode_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"


def fail(message):
    print(message)
    sys.exit(1)


def read_all(s):
    data = b""
    while True:
        chunk = s.recv(256)
        if not chunk:
            return data
        data += chunk


def tcp_outcome(host, port):
    """连一次：("data", 读到的) / ("reset", None) / ("closed", None) / ("refused", None) / ("timeout", None)。"""
    try:
        s = socket.create_connection((host, port), timeout=TIMEOUT)
    except socket.timeout:
        return "timeout", None
    except ConnectionRefusedError:
        return "refused", None
    with s:
        try:
            data = read_all(s)
        except ConnectionResetError:
            return "reset", None
    return ("data", data.decode()) if data else ("closed", None)


def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "serve":
        for target, arg in [(serve_tcp, 8080), (serve_tcp, 7777), (serve_udp, 9090)]:
            threading.Thread(target=target, args=(arg,), daemon=True).start()
        serve_dns()
    elif cmd == "tcp":
        host, port, want = args[0], int(args[1]), args[2]
        kind, got = tcp_outcome(host, port)
        if (kind, got) != ("data", want):
            fail(f"TCP {host}:{port}：{kind} {got!r}，应该读到 {want!r}")
    elif cmd in ("tcp-reset", "tcp-closed", "tcp-timeout"):
        host, port = args[0], int(args[1])
        kind, got = tcp_outcome(host, port)
        want = cmd[len("tcp-") :]
        if kind != want:
            fail(f"TCP {host}:{port}：{kind} {got!r}，应该是 {want}")
    elif cmd == "udp":
        host, port, want = args[0], int(args[1]), args[2]
        s = socket.socket(family(host), socket.SOCK_DGRAM)
        s.settimeout(TIMEOUT)
        s.connect((host, port))
        s.send(b"ping")
        try:
            got = s.recv(256).decode()
        except socket.timeout:
            fail(f"UDP {host}:{port} 没有回包（或者回包的源地址不对）")
        if got != want:
            fail(f"UDP {host}:{port} 的对端是 {got!r}，应该是 {want!r}")
    elif cmd == "dns":
        server, name = args[0], args[1]
        s = socket.socket(family(server), socket.SOCK_DGRAM)
        s.settimeout(TIMEOUT)
        s.connect((server, 53))
        s.send(struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", 1, 1))
        try:
            reply = s.recv(2048)
        except socket.timeout:
            fail(f"{server} 没有回答（或者回包的源地址不对）")
        if reply[:2] != b"\x12\x34" or struct.unpack("!H", reply[6:8])[0] == 0:
            fail(f"{server} 没有回答 {name}")
        print(socket.inet_ntoa(reply[-4:]))
    else:
        fail(f"不认识的命令 {cmd}")


if __name__ == "__main__":
    main()
