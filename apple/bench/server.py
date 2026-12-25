#!/usr/bin/env python3
"""性能测试的压测服务器，跑在和 iPhone 同一个局域网的 Mac 上（见 apple/bench/README.md）。

TCP（默认 9001），第一行是命令：
  D <n>   发 n 个字节然后关闭（下载）
  U       一直读到对方关闭写方向，回复收到的字节数（上传）
  E       每收到一行原样发回（测连接还通不通）
  H       回复 ok，然后一直开着，直到对方关闭（测同时开着的连接）
UDP（默认 9002）：原样回显。
"""
import argparse
import asyncio
import socket

CHUNK = b"\0" * (256 * 1024)


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        line = (await reader.readline()).decode().split()
        if not line:
            return
        if line[0] == "D":
            left = int(line[1])
            while left > 0:
                n = min(left, len(CHUNK))
                writer.write(CHUNK[:n])
                await writer.drain()
                left -= n
        elif line[0] == "U":
            total = 0
            while chunk := await reader.read(1 << 20):
                total += len(chunk)
            writer.write(f"{total}\n".encode())
            await writer.drain()
        elif line[0] == "E":
            while echo := await reader.readline():
                writer.write(echo)
                await writer.drain()
        elif line[0] == "H":
            writer.write(b"ok\n")
            await writer.drain()
            while await reader.read(4096):
                pass
    except (ConnectionError, ValueError, IndexError):
        pass
    finally:
        writer.close()


class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tcp", type=int, default=9001)
    parser.add_argument("--udp", type=int, default=9002)
    parser.add_argument("--host", default="0.0.0.0", help="监听地址（在别人的机器上测时用 127.0.0.1）")
    args = parser.parse_args()
    server = await asyncio.start_server(handle, args.host, args.tcp, backlog=1024)
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    sock.bind((args.host, args.udp))
    await loop.create_datagram_endpoint(Echo, sock=sock)
    print(f"tcp :{args.tcp}  udp :{args.udp}", flush=True)
    async with server:
        await server.serve_forever()


asyncio.run(main())
