# Spectra iOS 真机验证

Spectra 在 Packet Tunnel 扩展中运行 Rust 内核。示例配置 `apple/config-ios.yaml` 用于验证 IPv4 直连和系统 DNS 劫持。

## 构建准备

在 Mac 上准备带 iOS SDK 的 Xcode 和由 rustup 管理的 Rust 工具链。以下命令从仓库根目录执行，把 `<UDID>` 换成真机的设备标识。

```sh
brew install xcodegen
rustup target add aarch64-apple-ios
(cd apple && xcodegen generate)
```

Xcode 的 Debug、Release 和 Bench 配置都构建并链接 `target/aarch64-apple-ios/release/libspectra_ffi.a`。Bench 配置（`Spectra-Bench` scheme）多编译性能测试的代码，见 [bench/README.md](bench/README.md)。修改 `project.yml` 或增删源码后重新运行 XcodeGen。

## 安装到 iPhone 或 iPad

连接 iOS 17 或更新版本的真机，在设备上信任 Mac 并启用开发者模式。在 Xcode 登录团队 `92DWFLY372` 的开发者账号，确认 App 和扩展都启用自动签名、App Group `group.com.zayrick.spectra` 和 Packet Tunnel 能力。

用 Xcode 打开 `apple/Spectra.xcodeproj`，选中 `Spectra` scheme 和这台真机，按 ⌘R 安装并启动。也可以用命令行签名构建并安装。

```sh
xcodebuild -project apple/Spectra.xcodeproj -scheme Spectra -configuration Debug \
  -derivedDataPath apple/build -destination 'id=<UDID>' -allowProvisioningUpdates build
xcrun devicectl device install app --device '<UDID>' \
  apple/build/Build/Products/Debug-iphoneos/Spectra.app
```

首次安装后若打不开 App，提示 `profile has not been explicitly trusted`，在设备的「设置 → 通用 → VPN 与设备管理」中信任开发者，再打开 Spectra。

## 配置

可以把 `apple/config-ios.yaml` 传到设备的「文件」，在 Spectra 点「导入配置文件」。也可以先打开一次 Spectra，让 App 创建共享目录，再从 Mac 推送配置。配置和日志都放在 `Library/Spectra/`，因为 `devicectl` 只能访问共享容器的 `Library/`。

```sh
xcrun devicectl device copy to --device '<UDID>' \
  --domain-type appGroupDataContainer --domain-identifier group.com.zayrick.spectra \
  --source apple/config-ios.yaml --destination Library/Spectra/config.yaml
```

推送后切回 Spectra，在「预览配置」核对内容。

## 验证 IPv4 直连和系统 DNS

1. iOS 同时只能连接一个 VPN。先断开 Shadowrocket 等其他 VPN，再在 Spectra 点「启动」。首次启动时允许系统添加 VPN 配置，等状态变为「已连接」。
2. 在真机上用 Safari 打开 `http://1.1.1.1/cdn-cgi/trace`，确认页面显示 `ip=` 等字段。再打开一个 DNS 尚未缓存的域名，触发系统 DNS 查询。
3. 打开「日志」，对照请求时间核对以下片段。直连 TCP 行的目标应为 `1.1.1.1`。

   ```text
   入站 tun-in 接管 App 的 TUN 网卡 utunN，地址 [172.19.0.1/30]
   隧道已启动
   [tun-in] tcp ... -> direct
   [tun-in] udp ... => 172.19.0.2:53 -> hijack-dns
   ```

可用以下命令把日志取回 Mac。

```sh
xcrun devicectl device copy from --device '<UDID>' \
  --domain-type appGroupDataContainer --domain-identifier group.com.zayrick.spectra \
  --source Library/Spectra/spectra.log --destination ./spectra.log
```

真机已验证 iOS Network Extension 的 `system` 栈可用，转发用的 TCP 监听必须通过 `IP_BOUND_IF` 绑定到 utun（同 sing-tun 的 `ForwarderBindInterface`），否则改写后的 SYN 得不到回应。

## 已知缺陷：只配 IPv4 时 IPv6 绕过隧道

示例配置只给网卡配了 IPv4，`auto-route` 也就只装 IPv4 默认路由。手机所在网络有 IPv6 时（蜂窝网络通常有），
App 查 AAAA 拿到真实的 IPv6 地址，系统发现 IPv6 不走 VPN，直接从物理网卡连出去，这部分流量不经过 spectra，规则也不起作用。
桌面上 `strict-route` 会在网卡没有 IPv6 地址时禁止 IPv6，iOS 上还没有对应的处理。

能想到的修法，等有 IPv6 环境再做：

- 配置里加 IPv6 地址（比如 `fdfe:dcba:9876::1/126`），让 IPv6 也进隧道。需要先完成下面的 IPv6 真机验证。
- 兜底：只配了 IPv4 时，App 也装 IPv6 默认路由把 IPv6 吸进网卡丢掉，或者 DNS 对 AAAA 回空。

只在纯 IPv4 网络（比如没有 IPv6 的 Wi-Fi）上验证时不受影响。

## 待真机验证

现在没有 IPv6 测试环境，IPv6 只有单元测试（解包、扩展头、分片重组、地址过滤），真机一项都没测过：

- 双栈配置使用 IPv6 `/126` 时，IPv6 TCP 连接和 DNS 查询能否收到回复，转发监听的 `IPV6_BOUND_IF` 是否和 IPv4 一样生效。
- 有 IPv6 的网络上，直连出站的 Happy Eyeballs（IPv4、IPv6 交替尝试）是否正常。
- 内核异常退出后，「最近断开原因」能否显示退出原因，再次启动能否接管 utun 并完成同一 Safari 请求。
