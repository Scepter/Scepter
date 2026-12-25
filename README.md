<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/scepter-icon-dark.svg">
    <img src="docs/brand/scepter-icon-light.svg" width="96" alt="Scepter">
  </picture>
</p>

<h1 align="center">Scepter</h1>

<p align="center">A network proxy core written in Rust.</p>

<p align="center">English | <a href="README.zh.md">简体中文</a></p>

Scepter routes TCP and UDP traffic by rule. It runs from the command line on Linux, macOS and Windows, and as a library inside an iOS Packet Tunnel extension.

> [!NOTE]
> Scepter is in early development. The configuration format may still change.

## Features

- **Multi-protocol**: common proxy protocols and tunnels, with a choice of transport layers.
- **Inbounds**: local proxy, TUN, port forwarding, and transparent proxying on Linux.
- **Routing**: match by domain, IP, port or rule set. Protocol sniffing recovers the target domain.
- **DNS**: separate resolution for client queries, routing, direct dials and node addresses. Plain and encrypted upstreams, with Fake-IP.
- **Groups**: manual selection, lowest latency, fallback and load balancing.
- **Full-cone UDP**: one source keeps the same external address across destinations when it uses the same outbound.
- **Config reload**: apply an edited config with `kill -HUP` or the Control API. Existing TCP connections stay up, and a broken config leaves the old one running.
- **Control API**: manage a running core over HTTP, or use the [web panel](panel/).

## Quick start

You need a recent stable Rust toolchain, CMake and a C/C++ compiler with libclang (for BoringSSL).

```sh
git clone --recurse-submodules https://github.com/Scepter/Scepter.git
cd Scepter
cargo build --release
```

Save this as `my-config.yaml`, replacing the server and password with your own:

```yaml
dns:
  servers:
    - tag: local
      address: udp://1.1.1.1
  final: local

inbounds:
  - tag: socks-in
    type: socks
    listen: 127.0.0.1:1080

outbounds:
  - tag: direct
    type: direct
  - tag: proxy
    type: trojan
    server: proxy.example.com:443
    password: your-password
    tls: { enabled: true }

route:
  rules:
    - match: { ip-cidr: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16] }
      action: { type: route, outbound: direct }
  final: proxy
```

Start Scepter, then send a request through it from another terminal:

```sh
./target/release/scepter my-config.yaml
curl -x socks5h://127.0.0.1:1080 https://example.com
```

Set `RUST_LOG=scepter=debug` for detailed logs. TUN mode needs root or administrator privileges, and on Windows `wintun.dll` next to the program.

## Documentation

- [Configuration reference](site/content/en/config/index.mdx) and [complete examples](site/content/en/config/examples.mdx)
- [Annotated sample configuration](config.yaml) (Chinese)
- [Architecture](docs/architecture.md) and [design notes](docs/design/) (Chinese)
- [Building the iOS app](apple/README.md) (Chinese)

## License

[Mozilla Public License 2.0](LICENSE). The submodules under `third_party/` keep their own licenses.
