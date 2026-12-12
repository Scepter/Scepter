# Scepter iOS 真机验证

Scepter 在 Packet Tunnel 扩展中运行 Rust 内核。示例配置 `apple/config-ios.yaml` 用于验证 IPv4 直连和系统 DNS 劫持。

## 构建准备

在 Mac 上准备带 iOS SDK 的 Xcode 和由 rustup 管理的 Rust 工具链。以下命令从仓库根目录执行，把 `<UDID>` 换成真机的设备标识。

```sh
brew install xcodegen
rustup target add aarch64-apple-ios
(cd apple && xcodegen generate)
```

Xcode 的 Debug、Release 和 Bench 配置都构建并链接 `target/aarch64-apple-ios/release/libscepter_ffi.a`：扩展用它运行内核，App 只用它在隧道没运行时显示、预选分组（`scepter_config_groups`，见 [groups.md](../docs/design/groups.md) 7.1），其余代码链接时去掉。`RustBuild` target 调 `build-rust.sh`，两个 target 都依赖它。Bench 配置（`Scepter-Bench` scheme）多编译性能测试的代码，见 [bench/README.md](bench/README.md)。修改 `project.yml` 或增删源码后重新运行 XcodeGen。

## 安装到 iPhone 或 iPad

连接 iOS 26 或更新版本的真机，在设备上信任 Mac 并启用开发者模式。在 Xcode 登录团队 `92DWFLY372` 的开发者账号，确认 App 和扩展都启用自动签名、App Group `group.com.zayrick.scepter` 和 Packet Tunnel 能力。

用 Xcode 打开 `apple/Scepter.xcodeproj`，选中 `Scepter` scheme 和这台真机，按 ⌘R 安装并启动。也可以用命令行签名构建并安装。

```sh
xcodebuild -project apple/Scepter.xcodeproj -scheme Scepter -configuration Debug \
  -derivedDataPath apple/build -destination 'id=<UDID>' -allowProvisioningUpdates build
xcrun devicectl device install app --device '<UDID>' \
  apple/build/Build/Products/Debug-iphoneos/Scepter.app
```

首次安装后若打不开 App，提示 `profile has not been explicitly trusted`，在设备的「设置 → 通用 → VPN 与设备管理」中信任开发者，再打开 Scepter。

## 配置

可以把 `apple/config-ios.yaml` 传到设备的「文件」，在 Scepter 点「导入配置文件」。也可以先打开一次 Scepter，让 App 创建共享目录，再从 Mac 推送配置。配置和日志都放在 `Library/Scepter/`，因为 `devicectl` 只能访问共享容器的 `Library/`。

```sh
xcrun devicectl device copy to --device '<UDID>' \
  --domain-type appGroupDataContainer --domain-identifier group.com.zayrick.scepter \
  --source apple/config-ios.yaml --destination Library/Scepter/config.yaml
```

推送后切回 Scepter，在「预览配置」核对内容。

## 验证 IPv4 直连和系统 DNS

1. iOS 同时只能连接一个 VPN。先断开其他 VPN，再在 Scepter 点「启动」。首次启动时允许系统添加 VPN 配置，等状态变为「已连接」。
2. 在真机上用 Safari 打开 `http://1.1.1.1/cdn-cgi/trace`，确认页面显示 `ip=` 等字段。再打开一个 DNS 尚未缓存的域名，触发系统 DNS 查询。
3. 打开「日志」的「实时」，对照请求时间核对以下片段（隧道的启动、停止在「文件」里）。直连 TCP 行的目标应为 `1.1.1.1`。
   「连接」页里能看到同样的连接：命中的规则、出站链和字节数。

   ```text
   入站 tun-in 接上 App 的包流，网卡 utunN，地址 [172.19.0.1/30]
   隧道已启动
   [tun-in] tcp ... -> direct
   [tun-in] udp ... => 172.19.0.2:53 -> hijack-dns
   ```

日志文件只有告警、错误和隧道的启动、停止（内核的全部日志在扩展进程的缓冲里，经「实时」看）。可用以下命令把文件取回 Mac。

```sh
xcrun devicectl device copy from --device '<UDID>' \
  --domain-type appGroupDataContainer --domain-identifier group.com.zayrick.scepter \
  --source Library/Scepter/scepter.log --destination ./scepter.log
```

真机已验证 iOS Network Extension 的 `system` 栈可用，转发用的 TCP 监听必须通过 `IP_BOUND_IF` 绑定到 utun，否则改写后的 SYN 得不到回应。
（这是以前直接读写 utun fd 时验证的；改成经 `NEPacketTunnelFlow` 收发之后要重新验证，见"待真机验证"。）

## 已知缺陷：只配 IPv4 时 IPv6 绕过隧道

示例配置只给网卡配了 IPv4，`auto-route` 也就只装 IPv4 默认路由。手机所在网络有 IPv6 时（蜂窝网络通常有），
App 查 AAAA 拿到真实的 IPv6 地址，系统发现 IPv6 不走 VPN，直接从物理网卡连出去，这部分流量不经过 scepter，规则也不起作用。
桌面上 `strict-route` 会在网卡没有 IPv6 地址时禁止 IPv6，iOS 上还没有对应的处理。

能想到的修法，等有 IPv6 环境再做：

- 配置里加 IPv6 地址（比如 `fdfe:dcba:9876::1/126`），让 IPv6 也进隧道。需要先完成下面的 IPv6 真机验证。
- 兜底：只配了 IPv4 时，App 也装 IPv6 默认路由把 IPv6 吸进网卡丢掉，或者 DNS 对 AAAA 回空。

只在纯 IPv4 网络（比如没有 IPv6 的 Wi-Fi）上验证时不受影响。

## 待真机验证

包改成经公开的 `NEPacketTunnelFlow` 收发（docs/design/platform.md「托管模式」）之后，要在真机上重新走一遍：

- IPv4 的 TCP（改写后经 `writePackets` 回注系统协议栈，由按地址找到的 utun 序号绑定的监听接受）、UDP、system-dns、ping、WireGuard 直通。
- 换网、停止后马上再启动；停止时还有没回来的 `readPackets`、正在执行的写回调。
- 大流量下的暂停、恢复（日志里没有"不合法"的包）、每批包数、峰值内存；`readPackets` 和 `readPacketObjects` 的 CPU 对比。
  暂停的次数和时长、输入队列的峰值、每批包数看 `scepter_stats` 的 `packet_flow`（Bench 构建记在 `stats.jsonl` 里）。

现在没有 IPv6 测试环境，IPv6 只有单元测试（解包、扩展头、分片重组、地址过滤），真机一项都没测过：

- 双栈配置使用 IPv6 `/126` 时，IPv6 TCP 连接和 DNS 查询能否收到回复，转发监听的 `IPV6_BOUND_IF` 是否和 IPv4 一样生效。
- 有 IPv6 的网络上，直连出站的 Happy Eyeballs（IPv4、IPv6 交替尝试）是否正常。
- 内核异常退出后，「最近断开原因」能否显示退出原因，再次启动能否接上包流并完成同一 Safari 请求。

隧道没运行时的分组（[groups.md](../docs/design/groups.md) 7.1）也还没在真机上验证过：

- 首次安装、还没有 VPN 配置时，导入 `config-ios.yaml` 后「策略」页显示 `select`，选中 `direct`，可以切换。
- 断开状态下把 `select` 切到 `proxy`，立即点「启动」：连上后扩展读到的第一份分组就是 `proxy`，日志里第一条经过 `select` 的连接走 `proxy`。
- 连着时在线切回 `direct`，断开：预览显示 `direct`（选择文件已被扩展更新）。
- 连着时导入新配置：分组仍是扩展在用的，副标题提示「新配置下次启动时使用」；断开后显示新配置的分组。
- 用 `devicectl` 推送一份分组写错的配置，回到 App：策略页保留之前的分组、顶部提示没能同步（第一次打开时整页显示错误），不能切换，「启动」后扩展报同样的错。
- NE 先取快照、App 后提交：断开时从系统设置里打开 VPN，App 收到状态通知前在 Scepter 里切换（窗口很短，可在 `StartInputs.read` 后加断点卡住扩展）。本轮运行值是旧的，磁盘上是新的；连上后 App 显示运行值，下次启动用新的。
- 两个写入者改不同分组：配置里放两个 selector A、B。断开时把 A 切到非默认项，启动，在线把 B 切到非默认项，断开：预览里 A、B 都是切过的（扩展写文件时重读了它，没有用启动时的旧内容盖掉 A）。
- 点击之后、写入之前换了配置：断开时切换分组，同时在另一个窗口（iPad）导入另一份配置：切换被放弃，提示「配置已经换了，请重新选择」，文件里没有这次的选择。

App 和扩展的交互（[app-ipc.md](../docs/design/app-ipc.md)）也还没在真机上验证过。App 一侧的请求日志在 Mac 的「控制台」里选中设备，按 subsystem `com.zayrick.scepter`、category `ipc` 过滤：

- 连着时锁屏几分钟再解锁，停在「策略」页：列表一直在，不出现红字；控制台里能看到回前台的 `groups` 请求。
- 连着时把 App 切到后台，在系统设置里断开再连上，回到 App：分组换成新一次运行的（测速遮罩、没保存的提示都清掉），之前排着的切换不会落到新的运行上。
- 测速中锁屏，等测速结束后再解锁：转圈结束，显示新结果或者显示为空，不卡在转圈。
- 连着时在系统设置里删掉 VPN 配置，回到 App：状态变成「无有效 VPN 配置」，策略页换成预览。
- 连着时用旧版本 App 启动的隧道，装上新版本 App 后打开「策略」页：提示「App 和扩展的版本不同，重新连接一次 VPN」，重连后正常。
- 改系统时间到过去，断开再连上：新的运行照样显示出来。
