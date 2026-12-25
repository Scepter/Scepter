# 对接系统：从 Apple NE 和 Android VpnService 得到的启发

相关文档：[tun.md](tun.md)　[network-change.md](network-change.md)

前提：
- Apple Network Extension：NE 只能在 App 的扩展里运行，内核不能自己打开 TUN。网卡由系统按扩展的设置建好，
  包经公开的 `NEPacketTunnelFlow` 收发；系统不提供拿到底层 fd 的受支持的办法，也不保证它一定是一个 fd。
- Android VpnService：由 App 创建 TUN，把 fd 交给内核。

---

1. **TUN 入站的"网卡"做成可替换的**：桌面版自己创建，Apple 上是扩展交来的包流，Android 以后是平台给的 fd。后面的协议栈、路由都不用关心包是从哪来的。
2. **内核从一开始就按"库"来组织代码**，命令行程序只是一层外壳（Rust 编译成 staticlib / xcframework，用 uniffi 或 C FFI 导出接口）。
3. **内存上限是硬约束**（iOS 上 NE 进程大约 50MB）：fake-ip 映射表、连接表这类会增长的结构要有容量上限。
4. TUN 的 `address` / `system-dns` 正好对应 NE 的地址设置和 `NEDNSSettings`。
5. **平台能力集中放在一个 trait 里**，至少包括：

   | 能力 | 为什么需要 |
   |---|---|
   | 打开网卡，返回 fd 或包流 | App 创建 TUN，内核只拿 fd（Android）或包流（Apple 的 `NEPacketTunnelFlow`） |
   | 保护 socket | VpnService 要求内核自己发出的 socket 先 `protect(fd)`，否则会被吸回 TUN 形成环路。direct 出站、DNS 上游、连接代理服务器的 socket 都要保护 |
   | 提供系统 DNS | Android App 读不到 `/etc/resolv.conf`，要由 App 推送进来 |

   把这些集中在一处定义，不用零散的全局变量 hook：散在各处的 hook 看不全宿主要提供什么，改了其中一个的类型也容易悄悄弄坏宿主。

---

## 现在的实现（`src/platform/`）

| 能力 | 代码 | 说明 |
|---|---|---|
| 收发 IP 包 | `TunDevice` | 桌面上是 tun-rs 的网卡，托管模式下是宿主的包流（`hosted.rs` 的 `TunPort` / `PortDevice`），测试里两种都有 |
| 保护 socket | `Network`，实现 `dial::Protect` | 只在开了 `auto-route` 时创建，交给 `Dialer`。Windows、macOS 绑默认网卡（`monitor.rs`），Linux 打标记。它还监控有没有换网，换了让 `Tunnel` 关掉已有的连接和 UDP 映射（`Instance` 里一个单独的任务，[network-change.md](network-change.md)）。Android 以后换成调 App 的 `protect(fd)` |
| 对系统的修改 | `Takeover` | TUN 打开后创建：路由、系统 DNS、Windows 防火墙。由几部分组成，各自 drop 时撤销，所以中途失败也会撤销已经做的。`Instance::stop` 先撤销它，再停入站 |
| 算路由、挑网卡 | `net.rs` | 不碰系统，三个平台共用，有单元测试 |

各平台的做法见 [tun.md](tun.md) 第 4 节。移动端的 App 自己设置路由和 DNS，不用 `Takeover`。

### 托管模式（iOS / macOS 的 Network Extension）

先 `FileSource::load` 读出输入（[storage.md](storage.md)），再 `HostedPrepared::new(inputs, cancel)`：按托管模式检查、换上下载好的远程规则集、建好内核要用的一切
（不监听、不起任务），带着 App 要给网卡做的设置（地址、MTU、DNS、要进和不进网卡的路由）。App 按设置
`setTunnelNetworkSettings` 之后，`Instance::start_hosted(prepared, port)` 启动的就是这一份，不再重新解析、读名单。
准备好的实例只能启动一次。哪些流量进隧道由内核按配置决定，`auto-route`、`route-exclude` 的含义和桌面上一样，
App 只负责装（iOS 上是 `includedRoutes`、`excludedRoutes`）；`strict-route` 托管模式下还不支持。

**包流**（`platform/hosted.rs`，C 接口见 `ffi/include/scepter.h` 的包流一节）：包经公开的 `NEPacketTunnelFlow` 收发，
内核不碰 utun。

- 数据面句柄 `TunPort`（C 里是 `scepter_tun_port`）和实例分开：实例的控制接口要调用方串行，包流线程一直在交包，
  不能和它们挤在一起。它是 `Arc`，扩展和内核各持一份。
- 输入（`scepter_tun_input`）：扩展把 `readPackets` 读到的一批包交给内核，内核在调用里复制能放下的前几个，返回接受了几个；
  没接受的尾部扩展留着以后再交。队列有两个上限同时生效：最多 256 个包、512 KiB（1 Gbit/s 下约 4 毫秒的流量，一个最大的
  IP 包放进空队列一定放得下）。到了高水位（192 个包或 384 KiB）返回 PAUSED 和一个 pause_id，扩展不再发起新的读；
  收包循环排空到低水位（不超过 64 个包而且不超过 128 KiB）时用这个 id 回调 `resume`，每个 id 最多一次。
  高低水位隔开一段，免得在水位附近反复暂停、恢复。非法的包（空的、超长的、协议族和 IP 头对不上）算接受了、丢掉、计数，
  不会让输入卡住。入队、水位、pause_id、关闭都在一把锁里改，一批包锁一次；回调扩展时不拿这把锁。
- 输出：收包循环按轮处理（`TunDevice::flush`，见 [tun.md](tun.md) 第 1 节），写出的包复制进一块连续的缓冲，一轮处理完
  或者攒满一批（64 个包或 256 KiB）时在当前的工作线程上同步回调 `write`，扩展在回调里直接 `writePackets`
  （`NEPacketTunnelFlow` 声明了线程安全）。只有收包循环一个执行者，批次的先后就是包的先后。扩展报告写失败时这批按丢包算，
  不重试：不知道写成了几个，重试可能重复交付。
- 扩展这边（`apple/PacketTunnel/PacketFlow.swift`）：每一轮一个专门的串行输入队列，发起读、读完成、交给内核、留下尾部、
  处理恢复、停止都在上面，任何时刻最多一个 `readPackets` 在途。`resume` 回调只往这个队列投递：它可能比
  `scepter_tun_input` 的返回还早到，投递之后到了队列上时状态已经是 paused，再核对 id。交给内核的包桥接成 `NSData`
  用它的 `bytes`，调用期间保活；写回调里用 `Data(bytes:count:)` 复制，整批一次 `writePackets`，用 `autoreleasepool` 包住。
  默认用 `readPackets`。Bench 可以只把读取换成 `readPacketObjects`，仍用 `writePackets` 写回。
  在手机回环 1 Gbit/s 下两种读法的系统 CPU 接近，用户态 CPU 后者较低，见 [真机对比](../../apple/bench/README.md)。
- 计数：交进来的批数和包数、非法包，暂停的次数和总时长，输入队列的峰值，写回的批数、包数和没写成的包数
  （`TunPort::stats`，C 接口经 `scepter_stats` 的 `packet_flow` 读）。上面的水位和批的大小是估的初值，
  真机上按这些数再调（Bench 构建的 `stats.jsonl` 会记下来，见 `apple/bench/README.md`）。只在已经拿着的锁里加，
  或者每批一次原子加，不给每个包添开销。
- **停止顺序**：扩展先停止发起新的读，在输入队列上同步走一次，确认没有正在执行的 `scepter_tun_input`（还没回来的
  `readPackets` 不等，回来时发现已经停了就丢掉）；`scepter_stop` 先关掉包流（之后输入返回 CLOSED，等在途的回调返回，
  之后不再回调），再停内核（最多等几秒，停不干净也返回），最后不再调用 `on_exit`；返回之后扩展才释放数据面句柄和回调的上下文。

**TCP**：现在交给系统协议栈（[tun.md](tun.md) 第 1 节）。改写后的包经 `writePackets` 写回，和以前写 fd 一样进系统协议栈，
由网卡地址上的本机监听接受。监听要绑在隧道网卡上（`IP_BOUND_IF`），不绑的话 iOS 上改写后写回网卡的 SYN 得不到回应，
TCP 全部不通（真机验证过）。网卡序号按公开的接口找（`platform/apple.rs`）：`getifaddrs` 按配置的网卡地址和地址族匹配
（不看名字是不是 utun 开头），`if_nametoindex` 取序号；每个地址都要正好在一块网卡上，双栈时还要是同一块；地址还没生效时
隔 200 毫秒再找，最多 10 次；找不到或者认不出唯一的一块时启动失败，不退回去绑所有网卡。网卡（包流）和 TCP 终结
（系统协议栈加监听）是分开的两层，以后换成用户态的 TCP 不用动包流。

- 只在 `cfg(desktop)`（Linux、macOS、Windows，见 build.rs）上有 `open_tun`、`Takeover`、`Network`；iOS 只能走托管模式。
- 不建 `Network`：Network Extension 进程自己的 socket 本来就不走隧道（不开 `includeAllNetworks`）。
- C 接口在 `ffi/`（头文件 `ffi/include/scepter.h`），iOS App 在 `apple/`。
- 已知缺陷：网卡只配了 IPv4 时，IPv6 流量不进隧道，直接从物理网卡出去（相当于没有 `strict-route`）。
  托管模式下 IPv6 也还没在真机上验证过（没有测试环境）。见 `apple/README.md` 的"已知缺陷"和"待真机验证"。

### 宿主接口：哪些事交给 App，哪些由宿主层按平台定

托管模式下内核不知道自己跑在哪种宿主里（iOS 的 NE、macOS 的 NE，以后 Android 的 VpnService）。
和平台有关的东西分成两类，都做成通用接口，不在内核里按 `target_os` 分支：

1. **平台事件由宿主通知内核。** 现在有两件：**网络路径有更新**，和 **Wi-Fi 叫什么**（只在配置里有 `ssid` 规则时）。
   - 桌面上 `Network::watch` 自己监控，换了网时调用 `Tunnel::reset`（关掉已有的连接、UDP 映射；换网前发出的 DNS 查询不再写缓存，
     已有的缓存照旧按 TTL 用，正在建立的连接有自己的时限）。托管模式没有 `Network`，由宿主通知。
   - 接口：`Control::path_updated(index)`，C 接口 `scepter_path_updated(instance, index)`，和 `scepter_groups` 等一样要和
     同一个 instance 上的其他调用串行。宿主只报告现在的默认物理网卡（0 是没有网），每次通知都报，不去重。
   - Wi-Fi 的名字：`Control::uses_ssid()` / `set_ssid(name)`，C 接口同名。只报名字，规则的结果变没变由内核判断。
   - 是不是换了网由内核判断，和桌面是同一份代码（[network-change.md](network-change.md)）。
     iOS 上是 `apple/PacketTunnel/DefaultNetworkMonitor.swift`（`NWPathMonitor`）：`availableInterfaces` 按系统偏好排序，
     取第一个 Wi-Fi、蜂窝或有线网卡。回调在 provider 的串行队列上，核对是不是这一轮的内核，上一轮迟到的回调不会影响新的内核。
     Android 以后用 `ConnectivityManager.NetworkCallback`。
2. **平台决定的默认值由宿主层按平台选一份 `Defaults`，用户配置里写了的照旧优先。**
   - `scepter::Defaults { limits, tun_mtu }`：`Defaults::default()` 是现在的桌面默认值；
     `with_constrained_limits()` 换成内存受限环境的 `limits`（iOS NE 约 50 MB，取值见 README 第 4.7 节"受限环境"一列）；
     `with_tun_mtu(n)` 换 TUN 的默认 MTU。
   - `Config::parse_with(text, &defaults)`，`Config::parse(text)` 等于用桌面默认值。用户写了的字段用用户的
     （哪怕写成和桌面默认值一样），没写的用 `defaults`：`limits` 按项补，每个 tun 入站没写 `mtu` 时补 `tun_mtu`。
     实现上一次按类型解析：`limits` 先读成每项是 `Option` 的输入（写成 `null` 照样报错，不当成没写），
     tun 的 `mtu` 同样；解析完再补齐。补齐的函数逐项列出，以后加了一项而忘了接上时编译不过。
   - 选哪一份是平台事实，放在平台胶水层（`ffi/src/lib.rs` 的 `ne_defaults`）一处，`scepter_load` 用它解析，
     装到网卡上的 MTU 和内核用的是同一份配置里的同一个值：Apple 的 NE 里 `tun_mtu = 4064`（utun 超过它会变慢，
     iOS 上实测，macOS 上待验证）；只有 iOS 用受限的 `limits`，macOS 的 NE 没有 iOS 那样的内存上限，先和桌面一样。
     以后 Android 的胶水层同样在一处选。
   - `apple/config-ios.yaml` 不再抄一份 `limits` 和 `mtu`。

不做的：日志批量交付。内核的日志回调本来就要求"回调里不要做慢的事"，宿主把行放进内存队列再批量落盘
（iOS 的 `TunnelLog`）已经足够，每个宿主写盘方式不同，放进 ffi 并不能省掉宿主那一层；日志风暴的根因
（名额满了逐包告警）已经在内核里限频（`tunnel/rejects.rs`），对所有宿主都有效。
