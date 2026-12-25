# Scepter iOS 真机验证

Scepter 在 Packet Tunnel 扩展中运行 Rust 内核。示例配置 `apple/config-ios.yaml` 用于验证 IPv4 直连和系统 DNS 劫持。

## 构建准备

在 Mac 上准备带 iOS SDK 的 Xcode 和由 rustup 管理的 Rust 工具链。以下命令从仓库根目录执行，把 `<UDID>` 换成真机的设备标识。

```sh
brew install xcodegen
rustup target add aarch64-apple-ios
(cd apple && xcodegen generate)
```

Xcode 的 Debug、Release 和 Bench 配置都构建并链接 `target/aarch64-apple-ios/release/libscepter_ffi.a`：扩展用它运行内核，App 只用它在隧道没运行时显示、预选分组（`scepter_preview`，见 [groups.md](../docs/design/groups.md) 7.1），其余代码链接时去掉。`RustBuild` target 调 `build-rust.sh`，两个 target 都依赖它。Bench 配置（`Scepter-Bench` scheme）多编译性能测试的代码，见 [bench/README.md](bench/README.md)。修改 `project.yml` 或增删源码后重新运行 XcodeGen。

## 安装到 iPhone 或 iPad

连接 iOS 26 或更新版本的真机，在设备上信任 Mac 并启用开发者模式。在 Xcode 登录团队 `92DWFLY372` 的开发者账号，确认 App 和扩展都启用自动签名、App Group `group.com.zayrick.scepter` 和 Packet Tunnel 能力。

用 Xcode 打开 `apple/Scepter.xcodeproj`，选中 `Scepter` scheme 和这台真机，按 ⌘R 安装并启动。也可以用命令行签名构建并安装。

```sh
# 用 Xcode 的编译工具，避免 BoringSSL 误用其他平台的工具。
export PATH="/usr/bin:$PATH"
xcodebuild -project apple/Scepter.xcodeproj -scheme Scepter -configuration Debug \
  -derivedDataPath apple/build -destination 'id=<UDID>' -allowProvisioningUpdates build
xcrun devicectl device install app --device '<UDID>' \
  apple/build/Build/Products/Debug-iphoneos/Scepter.app
```

首次安装后若打不开 App，提示 `profile has not been explicitly trusted`，在设备的「设置 → 通用 → VPN 与设备管理」中信任开发者，再打开 Scepter。

## 配置

可以把 `apple/config-ios.yaml` 传到设备的「文件」，在 Scepter 的「设置 → 配置文件」里导入。可以有好几份，点一份就用它。

也可以先打开一次 Scepter，让 App 创建共享目录，再从 Mac 推送配置：每份是 `configs/` 下的一个目录，目录名随意，没改过名字时也是显示的名字。配置和日志都放在 `Library/Scepter/`，因为 `devicectl` 只能访问共享容器的 `Library/`。

```sh
xcrun devicectl device copy to --device '<UDID>' \
  --domain-type appGroupDataContainer --domain-identifier group.com.zayrick.scepter \
  --source apple/config-ios.yaml --destination Library/Scepter/configs/test/config.yaml
```

推送后切回 Scepter，在「配置文件」页选中它；左滑「查看」可以核对内容。App 回到前台时自动重读，不用手动刷新。推送到已有的目录就是换掉内容。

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

真机已验证 `NEPacketTunnelFlow` 配合 `system` 栈可用。转发用的 TCP 监听通过 `IP_BOUND_IF` 绑定到按地址找到的 utun，
改写后的 SYN 经 `writePackets` 回注系统协议栈。以前验证过，漏掉绑定时 SYN 得不到回应。

## 已知缺陷：只配 IPv4 时 IPv6 绕过隧道

示例配置只给网卡配了 IPv4，`auto-route` 也就只装 IPv4 默认路由。手机所在网络有 IPv6 时（蜂窝网络通常有），
App 查 AAAA 拿到真实的 IPv6 地址，系统发现 IPv6 不走 VPN，直接从物理网卡连出去，这部分流量不经过 scepter，规则也不起作用。
桌面上 `strict-route` 会在网卡没有 IPv6 地址时禁止 IPv6，iOS 上还没有对应的处理。

能想到的修法，等有 IPv6 环境再做：

- 配置里加 IPv6 地址（比如 `fdfe:dcba:9876::1/126`），让 IPv6 也进隧道。需要先完成下面的 IPv6 真机验证。
- 兜底：只配了 IPv4 时，App 也装 IPv6 默认路由把 IPv6 吸进网卡丢掉，或者 DNS 对 AAAA 回空。

只在纯 IPv4 网络（比如没有 IPv6 的 Wi-Fi）上验证时不受影响。

## 包流真机验证（2026-12-13）

iPhone 15 Pro，iOS 27.2.1，Bench 构建，MTU 4064。以 `config-ios.yaml` 为基础，WireGuard 和回环测试另加路由。

| 项目 | 观察 |
|---|---|
| IPv4 TCP | 扩展按地址找到 utun9。4 条连接都收到 Mac 的确认，四流上传和下载每步各收齐 1 GB。访问 `1.1.1.1:80` 命中 direct，收到 HTTP 301。 |
| UDP、system-dns | 6 个 socket 的 180 个回显全到。查询 100 个新域名都成功，fake-ip 条目增加 100，UDP 映射保持 0。 |
| ping | 用非特权 ICMP socket 向 Mac 域名的假 IP 发 Echo，5/5 收到回复，校验了 ID、序号和随机载荷。 |
| WireGuard | 在 Mac 另起只接收测试端口的对端，手机连对端内层地址。TCP 直通 3/3 收到确认、双向各 8 MB 校验通过，UDP 通道回显 90/90。 |
| 换网 | 同一扩展进程观察到 Wi-Fi → 无网络 → 蜂窝 → Wi-Fi。公网 HTTP 38/38 收到响应，含蜂窝上的 3 次。默认网络仍为蜂窝时访问 Mac 的局域网地址失败（TCP 0/3、UDP 0/40）。切回 Wi-Fi 后同一轮新域名解析 50/50，另起一轮 TCP 3/3、UDP 60/60、ping 3/3。 |
| 停止、立即重启 | 在 `reading` 状态停止，连续 3 次断开即重连。两次在写回调内人为延迟返回，日志顺序均为进入 `scepter_stop`、写回调返回、退出 `scepter_stop`。重连后下载 4 MB、ping 5/5。 |
| 背压、内存和读法 | 包数、字节两种水位都触发过暂停，之后传输完成。批大小、暂停时间、峰值和两种读法的 CPU 见 [压测记录](bench/README.md)。 |

ping、换网和停止时序用了临时诊断代码。常规构建不延迟写回调，也不把连接明细写入文件。

## 待真机验证

现在没有 IPv6 测试环境，IPv6 只有单元测试（解包、扩展头、分片重组、地址过滤），真机一项都没测过：

- 双栈配置使用 IPv6 `/126` 时，IPv6 TCP 连接和 DNS 查询能否收到回复，转发监听的 `IPV6_BOUND_IF` 是否和 IPv4 一样生效。
- 有 IPv6 的网络上，直连出站的 Happy Eyeballs（IPv4、IPv6 交替尝试）是否正常。
- 内核异常退出后，「最近断开原因」能否显示退出原因，再次启动能否接上包流并完成同一 Safari 请求。

隧道没运行时的分组（[groups.md](../docs/design/groups.md) 7.1）也还没在真机上验证过：

- 首次安装、还没有 VPN 配置时，导入 `config-ios.yaml` 后「策略」页显示 `select`，选中 `direct`，可以切换。
- 断开状态下把 `select` 切到 `proxy`，立即点「启动」：连上后扩展读到的第一份分组就是 `proxy`，日志里第一条经过 `select` 的连接走 `proxy`。
- 连着时在线切回 `direct`，断开：预览显示 `direct`（选择文件已被扩展更新）。
- 连着时替换正在用的配置：分组仍是扩展在用的，副标题提示「新配置下次启动时使用」；断开后显示新配置的分组。
- 连着时点另一份配置：不断线换过去，分组换成那一份的，用的是那一份自己选过的节点。
- 用 `devicectl` 推送一份分组写错的配置，回到 App：策略页保留之前的分组、顶部提示没能同步（第一次打开时整页显示错误），不能切换，「启动」后扩展报同样的错。
- NE 先取快照、App 后提交：断开时从系统设置里打开 VPN，App 收到状态通知前在 Scepter 里切换（窗口很短，可在 `KernelInputs.load` 后加断点卡住扩展）。本轮运行值是旧的，磁盘上是新的；连上后 App 显示运行值，下次启动用新的。
- 两个写入者改不同分组：配置里放两个 selector A、B。断开时把 A 切到非默认项，启动，在线把 B 切到非默认项，断开：预览里 A、B 都是切过的（扩展写文件时重读了它，没有用启动时的旧内容盖掉 A）。
- 点击之后、写入之前换了配置：断开时切换分组，同时在另一个窗口（iPad）替换这份配置：切换被放弃，提示「配置已经换了，请重新选择」，文件里没有这次的选择。

App 和扩展的交互（[app-ipc.md](../docs/design/app-ipc.md)）也还没在真机上验证过。App 一侧的请求日志在 Mac 的「控制台」里选中设备，按 subsystem `com.zayrick.scepter`、category `ipc` 过滤：

- 连着时锁屏几分钟再解锁，停在「策略」页：列表一直在，不出现红字；控制台里能看到回前台的 `groups` 请求。
- 连着时把 App 切到后台，在系统设置里断开再连上，回到 App：分组换成新一次运行的（测速遮罩、没保存的提示都清掉），之前排着的切换不会落到新的运行上。
- 测速中锁屏，等测速结束后再解锁：转圈结束，显示新结果或者显示为空，不卡在转圈。
- 连着时在系统设置里删掉 VPN 配置，回到 App：状态变成「无有效 VPN 配置」，策略页换成预览。
- 连着时用旧版本 App 启动的隧道，装上新版本 App 后打开「策略」页：提示「App 和扩展的版本不同，重新连接一次 VPN」，重连后正常。
- 改系统时间到过去，断开再连上：新的运行照样显示出来。
