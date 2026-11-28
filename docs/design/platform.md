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

`Instance::start_hosted(config, fd, selections)`：网卡由 App 打开，路由、系统 DNS 由 App 装进系统，内核只复制一份 fd
（`F_DUPFD_CLOEXEC`）来收发包。`Config::hosted_tun` 做同样的检查，返回 App 要给网卡做的设置（地址、MTU、DNS、
要进和不进网卡的路由）。哪些流量进隧道由内核按配置决定，`auto-route`、`route-exclude` 的含义和桌面上一样，
App 只负责装（iOS 上是 `includedRoutes`、`excludedRoutes`）；`strict-route` 托管模式下还不支持。

- NE 不直接给 utun 的 fd，要扫一遍进程的 fd 找 utun 控制 socket（`platform::find_utun`，C 接口 `spectra_find_utun`）。
  识别 utun 的结构和常量只在 `platform/apple.rs` 写一份，接管时还会用同样的方法再确认一次交来的 fd。

- 只在 `cfg(desktop)`（Linux、macOS、Windows，见 build.rs）上有 `open_tun`、`Takeover`、`Network`；iOS 只能走托管模式。
- 不建 `Network`：Network Extension 进程自己的 socket 本来就不走隧道（不开 `includeAllNetworks`）。
- 转发 TCP 用的监听要绑在 utun 上（`IP_BOUND_IF`，同 sing-tun 的 `ForwarderBindInterface`）。不绑的话，
  iOS 上改写后写回网卡的 SYN 得不到回应，TCP 全部不通（真机验证过）。
- C 接口在 `ffi/`（头文件 `ffi/include/spectra.h`），iOS App 在 `apple/`。
- 已知缺陷：网卡只配了 IPv4 时，IPv6 流量不进隧道，直接从物理网卡出去（相当于没有 `strict-route`）。
  托管模式下 IPv6 也还没在真机上验证过（没有测试环境）。见 `apple/README.md` 的"已知缺陷"和"待真机验证"。
