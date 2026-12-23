<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/scepter-icon-dark.svg">
    <img src="docs/brand/scepter-icon-light.svg" width="96" alt="Scepter">
  </picture>
</p>

<h1 align="center">Scepter</h1>

<p align="center">用 Rust 编写的网络代理内核。</p>

<p align="center"><a href="README.md">English</a> | 简体中文</p>

Scepter 按规则分流 TCP 和 UDP 流量。它可以在 Linux、macOS 和 Windows 上以命令行运行，也可以作为库运行在 iOS 的 Packet Tunnel 扩展中。

> [!NOTE]
> Scepter 还在早期开发阶段，配置格式可能会变。

## 功能

- **出站**：Trojan、VLESS、Hysteria 2、SOCKS5、直连，以及 WireGuard 端点。协议支持时可叠加 TLS、WebSocket 和 gRPC。
- **入站**：SOCKS5、TUN、端口转发，以及 Linux 上的 TPROXY。
- **路由**：按域名、IP、端口和规则集匹配，通过 TLS、HTTP、QUIC 嗅探还原目标域名。
- **DNS**：客户端查询、路由判断、直连和节点地址可分别配置解析方式。上游支持 UDP、TCP、DoT 和 DoH，并支持 Fake-IP。
- **分组**：手动选择、延迟最低、按顺序回退和负载均衡。
- **Full-cone UDP**：同一来源经同一出站访问不同目标时，对外地址保持不变。
- **Control API**：通过 HTTP 管理运行中的内核，也可以使用[网页面板](panel/)。

## 快速开始

需要较新的稳定版 Rust 工具链、CMake，以及带 libclang 的 C/C++ 编译器（用于编译 BoringSSL）。

```sh
git clone --recurse-submodules https://github.com/Scepter/Scepter.git
cd Scepter
cargo build --release
```

把下面的内容保存为 `my-config.yaml`，服务器和密码换成你自己的：

```yaml
dns:
  servers:
    - tag: local
      address: udp://223.5.5.5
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
    - match: { domain: [+.cn] }
      action: { type: route, outbound: direct }
    - match: { ip-cidr: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16] }
      action: { type: route, outbound: direct }
  final: proxy
```

启动 Scepter，然后在另一个终端里通过它发一个请求：

```sh
./target/release/scepter my-config.yaml
curl -x socks5h://127.0.0.1:1080 https://example.com
```

需要详细日志时，设置 `RUST_LOG=scepter=debug`。TUN 模式需要 root 或管理员权限，Windows 上还要把 `wintun.dll` 放在程序旁边。

## 文档

- [配置参考](site/content/zh/config/index.mdx)和[完整示例](site/content/zh/config/examples.mdx)
- [带注释的配置范本](config.yaml)
- [代码结构](docs/architecture.md)和[设计文档](docs/design/)
- [构建 iOS App](apple/README.md)

## 许可证

[Mozilla Public License 2.0](LICENSE)。`third_party/` 下的子模块沿用各自的许可证。
