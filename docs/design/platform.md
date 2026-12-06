# 对接系统：从 Apple NE 和 Android VpnService 得到的启发

相关文档：[tun.md](tun.md)

来源：
- sing-box 在 Apple Network Extension 上的做法（`.tmp/sing-box/experimental/libbox/`）。NE 只能在 App 的扩展里运行，内核不能自己打开 TUN，只能由 App 从系统拿到 fd 再交给内核。
- mihomo 为 Android 客户端 CMFA 留的口子（编译标签 `cmfa`）。VpnService 也是由 App 创建 TUN，再把 fd 交给内核。

---

1. **TUN 入站的"打开网卡"做成可替换的**：桌面版自己创建，Apple 和 Android 从平台拿一个 fd。后面的协议栈、路由都不用关心 fd 是从哪来的。
2. **内核从一开始就按"库"来组织代码**，命令行程序只是一层外壳（Rust 编译成 staticlib / xcframework，用 uniffi 或 C FFI 导出接口）。
3. **内存上限是硬约束**（iOS 上 NE 进程大约 50MB）：fake-ip 映射表、连接表这类会增长的结构要有容量上限。
4. TUN 的 `address` / `system-dns` 正好对应 NE 的地址设置和 `NEDNSSettings`。
5. **平台能力集中放在一个 trait 里**，至少包括：

   | 能力 | 为什么需要 |
   |---|---|
   | 打开网卡，返回 fd | App 创建 TUN，内核只拿 fd |
   | 保护 socket | VpnService 要求内核自己发出的 socket 先 `protect(fd)`，否则会被吸回 TUN 形成环路。direct 出站、DNS 上游、连接代理服务器的 socket 都要保护 |
   | 提供系统 DNS | Android App 读不到 `/etc/resolv.conf`，要由 App 推送进来 |

   学 sing-box 的 `PlatformInterface`，把这些集中在一处定义；不要学 mihomo 那样用零散的全局变量 hook（`dialer.DefaultSocketHook`、`process.DefaultPackageNameResolver` 等，每处都要加注释 "never change type traits because it's used in CMFA"）。

---

## 现在的实现（`src/platform/`）

| 能力 | 代码 | 说明 |
|---|---|---|
| 收发 IP 包 | `TunDevice` | 桌面上是 tun-rs 的网卡，测试里是假网卡，托管模式下是 App 交来的 fd 的副本（`adopt_tun`） |
| 保护 socket | `Network`，实现 `dial::Protect` | 只在开了 `auto-route` 时创建，交给 `Dialer`。Windows、macOS 绑默认网卡（`monitor.rs`），Linux 打标记。它还监控默认网卡，换了时让 `Tunnel` 关掉已有的连接和 UDP 映射（`Instance` 里一个单独的任务）。Android 以后换成调 App 的 `protect(fd)` |
| 对系统的修改 | `Takeover` | TUN 打开后创建：路由、系统 DNS、Windows 防火墙。由几部分组成，各自 drop 时撤销，所以中途失败也会撤销已经做的。`Instance::stop` 先撤销它，再停入站 |
| 算路由、挑网卡 | `net.rs` | 不碰系统，三个平台共用，有单元测试 |

各平台的做法见 [tun.md](tun.md) 第 4 节。移动端的 App 自己设置路由和 DNS，不用 `Takeover`。

### 托管模式（iOS / macOS 的 Network Extension）

`Instance::start_hosted(config, fd, selections, mode)`：网卡由 App 打开，路由、系统 DNS 由 App 装进系统，内核只复制一份 fd
（`F_DUPFD_CLOEXEC`）来收发包。`Config::hosted_tun` 做同样的检查，返回 App 要给网卡做的设置（地址、MTU、DNS、
要进和不进网卡的路由）。哪些流量进隧道由内核按配置决定，`auto-route`、`route-exclude` 的含义和桌面上一样，
App 只负责装（iOS 上是 `includedRoutes`、`excludedRoutes`）；`strict-route` 托管模式下还不支持。

- NE 不直接给 utun 的 fd，要扫一遍进程的 fd 找 utun 控制 socket（`platform::find_utun`，C 接口 `scepter_find_utun`）。
  识别 utun 的结构和常量只在 `platform/apple.rs` 写一份，接管时还会用同样的方法再确认一次交来的 fd。

- 只在 `cfg(desktop)`（Linux、macOS、Windows，见 build.rs）上有 `open_tun`、`Takeover`、`Network`；iOS 只能走托管模式。
- 不建 `Network`：Network Extension 进程自己的 socket 本来就不走隧道（不开 `includeAllNetworks`）。
- 转发 TCP 用的监听要绑在 utun 上（`IP_BOUND_IF`，同 sing-tun 的 `ForwarderBindInterface`）。不绑的话，
  iOS 上改写后写回网卡的 SYN 得不到回应，TCP 全部不通（真机验证过）。
- C 接口在 `ffi/`（头文件 `ffi/include/scepter.h`），iOS App 在 `apple/`。
- 已知缺陷：网卡只配了 IPv4 时，IPv6 流量不进隧道，直接从物理网卡出去（相当于没有 `strict-route`）。
  托管模式下 IPv6 也还没在真机上验证过（没有测试环境）。见 `apple/README.md` 的"已知缺陷"和"待真机验证"。

### 宿主接口：哪些事交给 App，哪些由宿主层按平台定

托管模式下内核不知道自己跑在哪种宿主里（iOS 的 NE、macOS 的 NE，以后 Android 的 VpnService）。
和平台有关的东西分成两类，都做成通用接口，不在内核里按 `target_os` 分支：

1. **平台事件由宿主通知内核。** 现在只有一件：**默认网络换了**。
   - 桌面上 `Network::watch` 自己监控，换了时调用 `Tunnel::reset`（关掉已有的连接、UDP 映射；换网前发出的 DNS 查询不再写缓存）。
     托管模式没有 `Network`，由宿主通知；不通知的话换网后旧连接要等超时，换网前的 DNS 应答还会写进缓存。
   - 接口：`Control::network_changed()`（就是 `Tunnel::reset`），C 接口 `scepter_network_changed(instance)`，
     和 `scepter_groups` 等一样要和同一个 instance 上的其他调用串行。效果：通知正在转发的连接和 UDP 映射结束，
     换网前发出的 DNS 查询回来时不再写缓存；已有的缓存照旧按 TTL 用，正在建立的连接有自己的时限。
   - 语义和桌面一致：只在**默认网卡变了**时调用，宿主负责去重。第一次读到只当基线；没网了、又有网了各算一次。
     iOS 上是 `apple/PacketTunnel/DefaultNetworkMonitor.swift`（`NWPathMonitor`，同 sing-box 的
     `startDefaultInterfaceMonitor`）：`availableInterfaces` 按系统偏好排序，取第一个 Wi-Fi、蜂窝或有线网卡，按 index 比较。
     同一个网卡上换了 Wi-Fi 而中间没断网时认不出来。回调在 provider 的串行队列上，核对是不是这一轮的内核，
     上一轮迟到的回调不会重置新的内核。Android 以后用 `ConnectivityManager.NetworkCallback`。
2. **平台决定的默认值由宿主层按平台选一份 `Defaults`，用户配置里写了的照旧优先。**
   - `scepter::Defaults { limits, tun_mtu }`：`Defaults::default()` 是现在的桌面默认值；
     `with_constrained_limits()` 换成内存受限环境的 `limits`（iOS NE 约 50 MB，取值见 README 第 4.7 节"受限环境"一列）；
     `with_tun_mtu(n)` 换 TUN 的默认 MTU。
   - `Config::parse_with(text, &defaults)`，`Config::parse(text)` 等于用桌面默认值。用户写了的字段用用户的
     （哪怕写成和桌面默认值一样），没写的用 `defaults`：`limits` 按项补，每个 tun 入站没写 `mtu` 时补 `tun_mtu`。
     实现上一次按类型解析：`limits` 先读成每项是 `Option` 的输入（写成 `null` 照样报错，不当成没写），
     tun 的 `mtu` 同样；解析完再补齐。补齐的函数逐项列出，以后加了一项而忘了接上时编译不过。
   - 选哪一份是平台事实，放在平台胶水层（`ffi/src/lib.rs` 的 `parse_config`）一处，`scepter_tun_settings` 和
     `scepter_start` 共用，所以装到网卡上的 MTU 和内核用的一致：Apple 的 NE 里 `tun_mtu = 4064`（utun 超过它会变慢，
     iOS 上实测，macOS 上待验证）；只有 iOS 用受限的 `limits`，macOS 的 NE 没有 iOS 那样的内存上限，先和桌面一样。
     以后 Android 的胶水层同样在一处选。
   - `apple/config-ios.yaml` 不再抄一份 `limits` 和 `mtu`。

不做的：日志批量交付。内核的日志回调本来就要求"回调里不要做慢的事"，宿主把行放进内存队列再批量落盘
（iOS 的 `TunnelLog`）已经足够，每个宿主写盘方式不同，放进 ffi 并不能省掉宿主那一层；日志风暴的根因
（名额满了逐包告警）已经在内核里限频（`tunnel/rejects.rs`），对所有宿主都有效。
