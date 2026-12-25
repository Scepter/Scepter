// scepter 内核的 C 接口，给 iOS / macOS 的 Network Extension 用（scepter_start / scepter_stop / scepter_tun_input /
// scepter_groups / scepter_select / scepter_mode / scepter_set_mode / scepter_probe / scepter_rule_sets / scepter_update_rule_sets 只在 Apple 系统上有）。
// App 本身只用输入（scepter_load、scepter_preview、scepter_preselect、scepter_inputs_rule_sets…）和 scepter_string_free。
//
// 约定：
// - 传进来的字符串都是以 NUL 结尾的 UTF-8，只在调用期间有效（内核会自己复制）。
// - 返回的 `char *`（包括写进 `*err` 的错误）只读，不要修改；用原来的指针调用 scepter_string_free 释放一次。
// - `err` 可以是 NULL（不要错误信息）。成功时 `*err` 被置成 NULL。
// - Rust 的 panic 不会穿过这些函数：有 `err` 参数的函数把它当成错误返回，其他函数忽略它。
// - scepter_load / scepter_preselect / scepter_prepare / scepter_start / scepter_select / scepter_set_mode / scepter_stop 会阻塞，要在普通线程（比如 GCD 的后台队列）上调用，
//   不能在主线程、内核的回调里、或者别的 tokio 运行时的任务里调用。
#ifndef SCEPTER_H
#define SCEPTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// 日志级别。
#define SCEPTER_LOG_ERROR 1
#define SCEPTER_LOG_WARN 2
#define SCEPTER_LOG_INFO 3
#define SCEPTER_LOG_DEBUG 4
#define SCEPTER_LOG_TRACE 5

// 日志回调。在记日志的那个线程上同步调用：通常是内核的工作线程，也可能是正在调用本库函数的线程（函数出错时记的错误、
// scepter_prepare 的警告、scepter_tun_input 遇到描述不对的包时的告警等），所以会并发调用。`msg` 只在回调期间有效，要用就复制。
// 回调里不要做慢的事（比如同步写盘），会拖住内核的工作线程和调用方；不要同步等别的线程或队列（比如 dispatch_sync 到
// 交包的输入队列：它可能正在 scepter_tun_input 里等这个回调返回，会死锁）；也不要在回调里调用 scepter_set_logger（会死锁）。
typedef void (*scepter_log_fn)(void *ctx, int32_t level, const char *msg);

// 内核运行中因为出错而自己停下时调用，最多一次，在内核的线程上调用。`msg` 只在回调期间有效。
// 调用 scepter_stop 主动停止时不会调用。可能在 scepter_start 返回之前就被调用（刚启动就出错）。
// 回调里只能把"要停止"的消息投递出去（比如 cancelTunnelWithError，或者 dispatch 到别的队列）然后马上返回，
// 不能在回调里调用 scepter_stop：它要等内核的线程结束，而回调就在内核的线程上，会永远等下去。
typedef void (*scepter_exit_fn)(void *ctx, const char *msg);

// 装上日志，设置日志回调。第一次调用时装上进程里的日志缓冲（scepter_logs 读它），之后可以重复调用替换回调和规则；
// `log` 为 NULL 时不再调用回调（缓冲照样记）。
// `filter` 是 RUST_LOG 的写法（比如 "info"、"scepter=debug"），NULL 时用 "info"：决定记下哪些日志。
// `callback_level` 是 SCEPTER_LOG_*：只有不低于这个级别的才交给回调（比如 SCEPTER_LOG_WARN 只收告警和错误，
// INFO 只进缓冲，不跨 FFI）。
// 进程里已经有别的 tracing subscriber 时装不上，回调不会被调用，scepter_logs 报错。
// 它会等正在进行的回调都结束才返回，返回后旧的 `ctx` 不会再被用到。
void scepter_set_logger(scepter_log_fn log, void *ctx, const char *filter, int32_t callback_level);

// 进程里最近的日志（2048 条、256 KiB，满了挤掉最旧的；不属于某个 instance，启动失败的日志也在），
// `since` 之后的，最多 `limit` 条（至少 1 条），消息合计约 64 KiB。第一次传 0，之后传上一次的 next。
// 设计见 docs/design/connections.md 第 5 节。用 scepter_string_free 释放；失败返回 NULL，错误写进 *err：
// {"records":[{"seq":12,"time":1733000000000,"level":"info","message":"..."}],"next":12,"gap":false,"more":false}
// time 是 Unix 毫秒；level 是 error、warn、info、debug、trace。gap：since 之后有日志已经被挤掉了。
// more：还没读完，马上再读一次。since 比最后一条还大（比如别的进程的游标）时当成 0。可以在任何线程上调用。
char *scepter_logs(uint64_t since, uint32_t limit, char **err);

typedef struct scepter_cancel scepter_cancel;

// ---------- 输入（docs/design/storage.md） ----------

// 取消句柄，见 scepter_load、scepter_inputs_update_rule_sets、scepter_prepare。触发后尽快返回（已经下完的照样保留），
// 触发在调用之前也算数。用 scepter_cancel_free 释放（不能还有调用在用它）。
// scepter_cancel_fire 可以在任何线程上调用，可以重复调用。
scepter_cancel *scepter_cancel_new(void);
void scepter_cancel_fire(const scepter_cancel *cancel);
void scepter_cancel_free(scepter_cancel *cancel);

// 宿主对"持着跨进程锁"这段时间的许可。iOS 的 App 在共享容器里持着文件锁时被挂起会被系统杀掉（0xdead10cc），
// 要用它把持锁的区间告诉后台时间的管理。每次试着加锁之前调 enter，返回 false 就不再试、报错；
// 没拿到锁、或者放开锁之后调 leave。都在调用本库函数的那个线程上同步调用，只在调用期间用。
typedef struct {
    void *ctx;
    bool (*enter)(void *ctx);
    void (*leave)(void *ctx);
} scepter_lock_gate;

// 一次取定的输入：解析好的配置，和同一刻保存的分组选择、出站模式。预览、预选、规则集、启动都用它。
// 不可变，可以在几个线程上同时用。用 scepter_inputs_free 释放，或者交给 scepter_prepare；
// 这两个要等别的线程上用着它的调用都返回之后才能调。
typedef struct scepter_inputs scepter_inputs;

// 读出输入。`root` 是数据目录，不能被系统清理：规则集的 path 相对它，内核把模式（mode.json）和锁文件（shared.lock）放在这里。
// 每份配置一个目录 configs/<编号>/，里面是 config.yaml 和内核存的选择（selections.json）；current 写着用哪一份的编号，
// 每次读输入（包括 scepter_reload）时重新看。没有 current 时 root 自己就是唯一一份配置的目录。
// `cache` 是可以被清理的缓存目录（url 的规则集下载到这里）。
// 配置和选择在同一次持锁（shared.lock，flock）里读出来；替换 config.yaml、current 的一方也要拿着这把锁。
// 没有配置文件时返回 NULL、*err 也是 NULL；失败返回 NULL，错误写进 *err。
// 选择、模式的文件坏了或读不出来不算失败：当作没有，原因在 scepter_preview 的 problems 里，启动时记一条警告。
// `gate` 可以是 NULL：最多等 10 秒的锁；不是 NULL 时等多久由它决定。`cancel` 可以是 NULL。
//
// 配置里没写的项用这个平台的默认值：tun 的 mtu 默认 4064；iOS 上 limits 默认是内存受限环境的取值
// （docs/design/README.md 第 4.7 节），macOS 上和桌面一样。
scepter_inputs *scepter_load(const char *root, const char *cache, const scepter_lock_gate *gate,
                             const scepter_cancel *cancel, char **err);
void scepter_inputs_free(scepter_inputs *inputs);

// 配置文件原始字节的 SHA-256。
void scepter_inputs_digest(const scepter_inputs *inputs, uint8_t out[32]);

// 不需要实例：启动时各分组和出站模式是什么样，给 App 在隧道没运行时显示、预选（不测速）。
// 规则和 scepter_prepare 完全相同（default、保存的成员不在了回到 default、嵌套……），但只检查分组和模式的目标：
// 路由、DNS、TUN 的错误要到 scepter_prepare 才报。不碰网络和磁盘。
// 成功返回 JSON，配置有错返回 NULL，错误写进 *err：
// {"groups":[{"tag":"proxy","type":"selector",
//             "members":[{"tag":"auto","type":"url-test"},{"tag":"direct","type":"direct"}],"selected":"auto"},
//            {"tag":"auto","type":"url-test","members":[{"tag":"hk","type":"trojan"}],"selected":null}],
//  "mode":{"mode":"rule","global":"select","direct":"direct"},
//  "problems":{"selections":null,"mode":null}}
// groups 按配置里的书写顺序。members 是直接成员，按配置顺序（成员不能重复），type 是成员在配置里的 type；
// selected 是启动时选中的直接成员，只有 selector 有：按保存的 → default → 第一个。
// url-test、fallback、load-balance 是 null：还没有测试结果，不算选择。
// 配置里写了 ui 的分组多一个 "ui"，没写的字段是默认值，比如 "ui":{"hidden":true}；没写 ui 就没有这一项，成员不带 ui。
// 隐藏的分组照样在数组里，界面自己决定列不列（docs/design/groups.md 2.1）。和 scepter_groups 相同。
// mode.global 是全局模式交给的节点或分组，mode.direct 是直连模式交给的 direct 节点（配置里没有时是内核自己建的 "/direct"）。
// problems 是两个文件各自读不出来或者坏了的原因。
char *scepter_preview(const scepter_inputs *inputs, char **err);

// 实例没在运行时预先选好，下次启动生效：把 selector 分组 `group` 切到直接成员 `member`，或者切换出站模式。
// 按这份输入检查目标，再持锁确认 config.yaml 还是这一份才写。写好了返回 0；配置文件已经换了返回 1（没有写，*err 是 NULL）；
// 失败返回 -1，错误写进 *err，原来的文件不变。`gate` 同 scepter_load。
int32_t scepter_preselect(const scepter_inputs *inputs, const char *group, const char *member,
                          const scepter_lock_gate *gate, char **err);
int32_t scepter_preselect_mode(const scepter_inputs *inputs, const char *mode, const scepter_lock_gate *gate,
                               char **err);

// ---------- 准备 ----------

typedef struct scepter_prepared scepter_prepared;

// 准备一次启动：检查配置、建好内核要用的一切，但不监听、不起线程。只在有远程规则集还没下载过时联网。
// 返回的句柄交给 scepter_prepared_settings 拿网卡设置、交给 scepter_start 启动：启动的就是这里检查过的那一份，
// 之间配置或名单文件再变也不影响它（下次准备才看到）。失败返回 NULL，错误写进 *err。
// 不管启动没启动、成没成功，句柄都要用 scepter_prepared_free 释放一次。
//
// `inputs` 不管成败都被取走：之后不能再用，也不用释放。
// 配置里必须正好有一个 tun 入站，而且不能开 strict-route。
// 调用期间调用方要保证没有别人改本地的规则集文件（内核检查路径不越界和打开文件之间不加锁）。
// 有远程规则集还没下载过（或者缓存里的用不了）就先下载，下载不了返回 NULL；下载过的不等更新（docs/design/rule-set.md 7.4）。
// 保存的分组或成员已经不在配置里的忽略（成员不在时回到 default / 第一个），记一条警告。
// `cancel` 可以是 NULL：这一轮启动被停止时触发它，尽快返回错误"已取消"。调用期间不能释放它。
// 会阻塞（检查要几十毫秒，下载可能更久），在 GCD 的后台队列上调用。不需要在 scepter_start 的线程上调用。
scepter_prepared *scepter_prepare(scepter_inputs *inputs, const scepter_cancel *cancel, char **err);

// 准备好的实例的网卡设置（JSON），启动前后都能读，可以读多次。用 scepter_string_free 释放；`prepared` 是 NULL 时返回 NULL。
// {"ipv4":{"address":"172.19.0.1","prefix":30,
//          "routes":[{"address":"0.0.0.0","prefix":0}],
//          "exclude":[{"address":"192.168.0.0","prefix":16}]},
//  "ipv6":null,
//  "mtu":1500,
//  "dns":["172.19.0.2"]}
// ipv4 / ipv6：网卡没有这种 IP 的地址时是 null。routes 是要进网卡的路由（includedRoutes），
// exclude 是不进网卡的网段（excludedRoutes）：开了 auto-route 时 routes 是这种 IP 的默认路由、
// exclude 来自 route-exclude；没开时 routes 是 fake-ip 地址池里这种 IP 的网段（没有 fake-ip 时为空），
// exclude 是空数组。dns 只有开了 system-dns 时才有（网卡地址的下一个），否则是空数组。
char *scepter_prepared_settings(const scepter_prepared *prepared);

// 释放准备好的实例。NULL 时什么都不做。不能和用着它的 scepter_start、scepter_prepared_settings 同时调用。
void scepter_prepared_free(scepter_prepared *prepared);

// 没有实例在运行时，远程规则集（url）的状态：磁盘上有什么。不联网，会读、解析所有名单，不要在主线程上调用。
// 失败返回 NULL，错误写进 *err。按配置里的顺序，时间都是 Unix 秒：
// [{"tag":"geosite:cn","url":"https://…/cn.yaml","interval":86400,"detour":null,
//   "size":2495067,"entries":110000,"checked_at":1796530000,"next_at":null,"updating":false,"error":null}]
// size（字节）、entries（能用的条目）：还没下载过、缓存里的用不了时是 null。checked_at：上次确认是最新的时间。
// next_at：下次自动更新，只有实例在运行时才有。error：上一次更新失败的原因，失败时原来的内容照样能用。
char *scepter_inputs_rule_sets(const scepter_inputs *inputs, char **err);

// 没有实例在运行时更新远程规则集，`tag` 是 NULL 时更新全部，返回更新之后的状态（格式同上），每份成没成功看它的 error。
// 存在磁盘上，下次准备时用。实例在运行时用 scepter_update_rule_sets：这里更新的它看不到。
// 会阻塞（联网），在普通线程上调用。`cancel` 可以是 NULL；触发后返回 NULL，已经下载完的照样留着。
char *scepter_inputs_update_rule_sets(const scepter_inputs *inputs, const char *tag, const scepter_cancel *cancel,
                                      char **err);

typedef struct scepter_instance scepter_instance;

// ---------- 包流（NEPacketTunnelFlow） ----------
//
// 隧道的 IP 包经扩展用公开的 NEPacketTunnelFlow 收发：扩展把 readPackets 读到的包交给内核（scepter_tun_input），
// 内核把要写回系统的包整批交给扩展的 write 回调（扩展在回调里直接 writePackets）。设计见 docs/design/platform.md。

// 一个 IP 包。`family` 是 AF_INET 或 AF_INET6（主机字节序，就是 NEPacketTunnelFlow 的协议族），要和 IP 头的版本一致。
// 交给 scepter_tun_input 时 `data` 只需在调用期间有效；write 回调里的 `data` 只在回调期间有效，要用就复制。
typedef struct {
    const uint8_t *data;
    size_t len;
    int32_t family;
} scepter_packet;

typedef enum {
    // 都接受了，可以接着读。
    SCEPTER_TUN_READY = 0,
    // 内核的输入队列到了高水位：不要再发起新的读，没接受的包留着，等 resume 回调带着 pause_id 回来再交。
    // 没接受完时一定是这个状态。
    SCEPTER_TUN_PAUSED = 1,
    // 已经关闭（scepter_stop 开始了）：什么都没接受，不要再交。
    SCEPTER_TUN_CLOSED = 2,
    // 参数不对（port 是 NULL，或者 packets 是 NULL 而 count 不是 0）：什么都没接受。
    SCEPTER_TUN_INVALID = 3,
} scepter_tun_status;

typedef struct {
    // 接受了前几个包：在调用里已经复制好，调用方只留后面没接受的，以后按顺序再交。
    size_t accepted;
    // status 是 SCEPTER_TUN_PAUSED 时，resume 回调会带着的 id；否则是 0。
    uint64_t pause_id;
    scepter_tun_status status;
} scepter_tun_result;

// 把一批包写回系统（扩展在里面直接调 writePackets，NEPacketTunnelFlow 是线程安全的）。返回写成没有：
// 返回 false 时这批内核按丢包算，不重试（不知道写成了几个）。
// 在内核的工作线程上同步调用，同一时刻最多一个，批次的先后就是包的先后；调用期间内核不拿着别的锁。
// 回调里只写包：不能阻塞太久（拖住内核）；不能调用 scepter_stop（它要等回调返回，会死锁），也不要调用 scepter_tun_input
// （输入只从扩展的输入队列上交）。
typedef bool (*scepter_tun_write_fn)(void *ctx, const scepter_packet *packets, size_t count);

// scepter_tun_input 返回过 PAUSED(pause_id) 之后，内核把输入队列排空到低水位时调用，每个 pause_id 最多一次。
// 在内核的工作线程上调用，可能早于那次 scepter_tun_input 返回：回调里只能把消息投递到扩展的输入队列（比如 dispatch_async）
// 然后马上返回，由那个队列在处理完 PAUSED 之后再看 id 对不对。
typedef void (*scepter_tun_resume_fn)(void *ctx, uint64_t pause_id);

// 包流的回调表：write、resume 都不能是 NULL，`ctx` 原样传给两个回调。
typedef struct {
    scepter_tun_write_fn write;
    scepter_tun_resume_fn resume;
    void *ctx;
} scepter_tun_flow;

// 数据面句柄：scepter_start 给的，线程安全，和 instance 的控制接口分开（instance 的函数要串行，它不用）。
typedef struct scepter_tun_port scepter_tun_port;

// 把一批包交给内核（`count` 个，按读到的顺序）。内核在调用里复制前 `accepted` 个，调用返回后 `packets` 和包的内容
// 都可以释放。包数和字节两个上限同时生效；最大的 IP 包（64 KiB）在空队列里一定放得下。
// 描述不对的包（data 是 NULL、len 是 0 或超过 65535、family 和 IP 头对不上）算接受了、直接丢掉（内核计数），不会让输入卡住。
// 约定：只从扩展的一个串行队列上调用；任何时刻最多一个 readPackets 在途；返回 PAUSED 后不再发起新的读，
// 等 resume 带着同一个 id 回来，先把没接受的尾部交完（又暂停就再等），READY 之后才发起下一次读。
// 不调用包流的回调（write、resume），也不等内核（只拿一把很短的锁）；交来描述不对的包时会记告警，日志回调可能就在
// 这个线程上同步调用（见 scepter_log_fn）。
scepter_tun_result scepter_tun_input(scepter_tun_port *port, const scepter_packet *packets, size_t count);

// 释放数据面句柄。NULL 时什么都不做。在这个 instance 的 scepter_stop 返回之后、确认没有正在执行的 scepter_tun_input 时调用。
void scepter_tun_port_free(scepter_tun_port *port);

// 启动准备好的实例（scepter_prepare），在系统按 scepter_prepared_settings 设置好网卡（setTunnelNetworkSettings 完成）之后调用。
// 不管成没成功都取走了 `prepared` 里的内容：不能再用它启动（再调用返回 NULL），句柄仍由调用方用
// scepter_prepared_free 释放（可以在这之后马上释放）。
// 包经 `flow` 收发（见上面的包流）：成功时 `*port` 是数据面句柄，用它交读到的包；失败时 `*port` 是 NULL。
// 交给系统协议栈的 TCP 要在隧道网卡上监听：内核按配置的网卡地址找到这块网卡（地址还没生效时等一会儿），
// 找不到或者认不出唯一的一块时启动失败。
// 返回时所有入站都已经监听好，入站任务已经开始运行，可以马上开始读包。失败返回 NULL，错误写进 *err，不会再调用任何回调。
// `on_exit` 可以是 NULL。`flow->ctx`、`exit_ctx` 要一直有效，直到这个 instance 的 scepter_stop 返回（失败时到 scepter_start 返回）。
// 远程规则集运行中按 interval 在后台更新，更新好马上生效。
scepter_instance *scepter_start(scepter_prepared *prepared, const scepter_tun_flow *flow, scepter_exit_fn on_exit,
                                void *exit_ctx, scepter_tun_port **port, char **err);

// 同一个 instance 上的 scepter_groups、scepter_select、scepter_mode、scepter_set_mode、scepter_probe、scepter_path_updated、scepter_uses_ssid、scepter_set_ssid、scepter_stats、
// scepter_traffic、scepter_connections、scepter_close_connection、scepter_close_all_connections、scepter_rule_sets、scepter_update_rule_sets、scepter_stop 必须由调用方串行
// （比如都放在同一个串行队列上），scepter_stop 之后 instance 失效。内核因为出错自己停下后（on_exit 之后），
// 在 scepter_stop 之前仍然可以调用。除了要写盘的 scepter_select、scepter_set_mode，它们只读写内存，不等网络（耗时和分组的成员数成正比，还会写日志），
// 可以在任何线程上调用（内核的回调里除外）。

// 所有分组的状态，JSON 数组，按配置里的书写顺序。失败返回 NULL，错误写进 *err。
// [{"tag":"auto","type":"url-test","selected":"hk",
//   "members":[{"tag":"hk","type":"trojan","state":"up","delay_ms":120,"error":null},
//              {"tag":"jp","type":"socks","state":"down","delay_ms":null,"error":"超时"}]}]
// 分组的 type 是 selector、url-test、fallback 或 load-balance。members 是直接成员，按配置顺序，
// type 是成员在配置里的 type（节点是协议，分组是分组的种类）；selected 是现在用的
// 直接成员（load-balance 每条新连接换一个，是读取时下一条连接会用的那个）。只有 selector 能用 scepter_select 切换。
// state 按这个分组的测试条件（selector 用默认的）：up（delay_ms 是延迟）、down（error 是原因）、
// unknown（没测过，或者结果过期了）。成员是分组时，看它现在选中的节点。
// 分组上可能有 "ui"（配置里给界面用的设置），规则同 scepter_preview。
char *scepter_groups(const scepter_instance *instance, char **err);

// 把 selector 分组 `group` 切换到它的直接成员 `member`。成功返回 0，失败返回 -1，错误写进 *err。
// 之后的连接用新选择，已有的连接不受影响。切换后由内核保存，下次启动恢复；切换了但没能保存时照样返回 0，
// 原因写进 *save_error（可以是 NULL，不能和 err 是同一个地址；保存好了、没有切换时被置成 NULL）。会阻塞：等锁最多 2 秒，写盘。
int32_t scepter_select(const scepter_instance *instance, const char *group, const char *member, char **save_error,
                       char **err);

// 现在的出站模式和两个目标，JSON，格式同 scepter_preview 的 mode。失败返回 NULL，错误写进 *err。
char *scepter_mode(const scepter_instance *instance, char **err);

// 切换出站模式：`mode` 是 rule、global 或 direct。成功返回 0，失败（认不出来）返回 -1，错误写进 *err。
// 之后路由的连接用新模式；已有的连接不关（要马上生效就 scepter_close_all_connections），DNS 缓存不清。
// 保存和 `save_error` 同 scepter_select。
int32_t scepter_set_mode(const scepter_instance *instance, const char *mode, char **save_error, char **err);

// 测速完成的通知。`ok` 为 1：测完了，之后用 scepter_groups 读结果；为 0：中断（内核停了）。
// 整组测完时选择已经按新结果算过；测一个成员时，这个分组要是还有一轮没测完，选择等那一轮测完再算。
// 在内核的线程上调用，可能早于 scepter_probe 返回。回调里只能把消息投递出去然后马上返回，不能调用本实例的函数。
typedef void (*scepter_probe_fn)(void *ctx, int32_t ok);

// 立即测一个分组：它每个直接成员现在选中的节点，按它的测试条件（selector 用默认的）。`member` 不是 NULL 时
// 只测这一个直接成员。这个分组正在测时，整组的合并进这一轮；单独一个的先测，测完就通知，不等那一轮。
// 受理返回 0，之后 `done` 正好调一次，最晚在 scepter_stop 返回之前；失败返回 -1，错误写进 *err，`done` 不调。
// `done` 不能为 NULL；`ctx` 要一直有效，直到 `done` 被调用。
int32_t scepter_probe(const scepter_instance *instance, const char *group, const char *member,
                      scepter_probe_fn done, void *ctx, char **err);

// 远程规则集现在的状态，格式同 scepter_inputs_rule_sets。只读内存。失败返回 NULL，错误写进 *err。
char *scepter_rule_sets(const scepter_instance *instance, char **err);

// 更新一份远程规则集，`tag` 是 NULL 时更新全部。受理返回 0，不等做完（正在更新的不重复做），
// 进度和结果用 scepter_rule_sets 看；没有这一份返回 -1，错误写进 *err。
// 更新好的马上生效，只影响之后的连接（docs/design/rule-set.md 7.3）。
int32_t scepter_update_rule_sets(const scepter_instance *instance, const char *tag, char **err);

// 重载的结果。
typedef enum {
    SCEPTER_RELOADED = 0,         // 换上了
    SCEPTER_RELOAD_RESTART = 1,   // 改动里有要重启才能生效的，msg 说明是哪几项；什么都没变
    SCEPTER_RELOAD_FAILED = 2,    // 别的原因没换成；什么都没变
} scepter_reload_status;

// 重载完成的通知。换上了时 `digest` 是新配置文件的摘要（32 字节，同 scepter_inputs_digest），`msg` 是 NULL；
// 没换成时 `digest` 是 NULL，`msg` 是原因。两个指针只在回调期间有效。
// 在内核的线程上调用，可能早于 scepter_reload 返回。回调里只能把消息投递出去然后马上返回，不能调用本实例的函数。
typedef void (*scepter_reload_fn)(void *ctx, int32_t status, const uint8_t *digest, const char *msg);

// 重载配置：重读现在选中的那份配置文件，整份检查、建好以后一次换上（docs/design/reload.md）。已经在转发的 TCP 连接不断，
// 其余的按新配置重来。可能要等下载新加的远程规则集。
// 受理返回 0，之后 `done` 正好调一次，最晚在 scepter_stop 返回之前；失败返回 -1，错误写进 *err，`done` 不调。
// `ctx` 要一直有效，直到 `done` 被调用。换上以后分组、scepter_uses_ssid 的结果都可能变了，要重新读。
int32_t scepter_reload(const scepter_instance *instance, scepter_reload_fn done, void *ctx, char **err);

// 网络路径有更新：`index` 是现在的默认物理网卡（Wi-Fi、蜂窝、有线），0 是没有网。系统每通知一次就调一次，不用去重。
// 内核自己读这块网卡的地址，判断是不是换了网（换了网卡，或者网卡没换、地址换了）：换了就关掉正在转发的连接和 UDP 映射
// （客户端会重连），换网前发出的 DNS 查询回来时不再写缓存。断一下又回到原来的网不算。第一次调用只是记下来。
// iOS 上用 NWPathMonitor 的回调。`instance` 为 NULL 时什么都不做。
void scepter_path_updated(const scepter_instance *instance, uint32_t index);

// 配置里有没有按 Wi-Fi 名字匹配的规则（`ssid`）。没有就不用读名字。运行期间不变。
bool scepter_uses_ssid(const scepter_instance *instance);

// 现在的 Wi-Fi 叫什么。NULL：没连 Wi-Fi、默认网卡不是 Wi-Fi，或者读不到，这时 `ssid` 规则都不命中。
// 名字没变也可以调。有规则的结果跟着变时，内核关掉已有的连接，让它们按新的结果重连。
// 和 scepter_path_updated 配合：先报路径，再报名字。换了网时内核自己先当作不知道名字，等这里报来新的；
// 没有网时不用报：名字留着，断一下又回到原来的 Wi-Fi 时连接不受影响。
void scepter_set_ssid(const scepter_instance *instance, const char *ssid);

// 内核各项资源此刻的用量和一共传了多少字节，JSON（用 scepter_string_free 释放；失败返回 NULL，错误写进 *err）：
// {"upload":..,"download":..,"uptime_ms":..,"tasks":..,"tcp_connections":..,"udp_mappings":..,"udp_flows":..,"udp_channels":..,"udp_buffer":..,
//  "dns_inflight":..,"dns_cache":..,"fake_ip":..,"reverse_mapping":..,
//  "udp_mapping_rejects":..,"udp_flow_rejects":..,"udp_channel_rejects":..,"tcp_connection_rejects":..,
//  "system_dns_rejects":..,"udp_buffer_rejects":..,"udp_reply_queue_rejects":..,"tcp_drop_wait_rejects":..,
//  "route_rejects":..,"route_drops":..,
//  "udp_socks_received":..,"udp_socks_invalid":..,"udp_direct_received":..,"udp_tproxy_received":..,
//  "udp_tproxy_invalid":..,"udp_tun_received":..,"udp_tun_filtered":..,"udp_mapping_queue_rejects":..,
//  "udp_pending_rejects":..,"udp_mapping_limit_rejects":..,
//  "udp_route_denied":..,"udp_setup_drops":..,"udp_channel_sent":..,"udp_channel_send_failures":..,
//  "udp_channel_queue_rejects":..,"udp_channel_received":..,"udp_channel_discarded":..,"udp_outer_sent":..,
//  "udp_outer_send_failures":..,"udp_outer_received":..,"udp_wg_decrypt_failures":..,"udp_wg_filtered":..,
//  "udp_wg_queue_rejects":..,"udp_hy2_session_queue_rejects":..,"udp_hy2_datagram_queue_rejects":..,
//  "udp_hy2_datagram_pressure_rejects":..,
//  "udp_hy2_datagram_evictions":..,"udp_hy2_datagrams_submitted":..,"udp_hy2_datagram_send_failures":..,
//  "udp_hy2_datagrams_received":..,"udp_client_sent":..,"udp_client_send_failures":..,
//  "packet_flow":{"inputs":..,"input_packets":..,"invalid":..,"pauses":..,"paused_ms":..,"queue_peak_packets":..,
//                 "queue_peak_bytes":..,"writes":..,"write_packets":..,"write_failures":..}}
// upload、download 是这次运行一共的上行、下行字节（客户端这一侧，含已经关闭的连接），uptime_ms 是读的时候这次运行
// 开始多久了（单调时钟，毫秒）：隔一段时间读一次，字节差除以 uptime_ms 的差就是速度。
// *_rejects 是启动以来名额满了被拒绝的累计次数；route_rejects、route_drops 是被路由规则拒绝的累计次数和其中 drop 的
// 次数（docs/design/reject.md 第 7 节），不是名额满。其余是计数（udp_buffer 是字节）。
// udp_socks_received 到 udp_client_send_failures 是启动以来的 UDP 分环节累计值。部分计数有重叠，见 docs/design/connections.md 7.1。
// packet_flow 是包流的计数，真机上看输入暂停多频繁、每批多少个包：inputs、input_packets 是交进来的批数（带着包的
// scepter_tun_input，包括恢复后重交的尾部）和进了输入队列的包数，invalid 是丢掉的描述不对的包；pauses 是让扩展暂停读的
// 次数（发出的 pause_id），paused_ms 是一共暂停了多久（正在暂停的算到现在）；queue_peak_packets、queue_peak_bytes 是
// 输入队列最深的时候；writes、write_packets 是 write 回调的次数和交出的包数，write_failures 是回调返回 false 的那些批里的
// 包数。除了两个峰值都是启动以来的累计。各项分别读取，不是同一瞬间的快照。
// 和 scepter_groups 一样要和同一个 instance 上的其他调用串行。
char *scepter_stats(const scepter_instance *instance, char **err);

// 首页流量图的数据（docs/design/connections.md 第 7 节）：按秒的流水账里 `since` 之后已经结束的秒，和现在的累计。
// 第一次 has_since 传 false；之后传上一次的 to。用 scepter_string_free 释放；失败返回 NULL，错误写进 *err：
// {"from":40,"to":160,"buckets":[[41,1200,53000],[97,80,0]],"sampled_ms":160420,"upload":..,"download":..,"connections":12}
// 秒号从这次运行开始算（含设备睡眠的单调时钟），第 n 秒是 [n, n+1) 秒里计的字节，口径同 scepter_stats 的总量。
// 覆盖的秒是 [from, to)，都已经结束、不会再变；范围里没列出来的秒是 0。from 等于 since 时是增量，接在后面；
// 不等于时（第一次、游标已经掉出最近 120 秒）是时间窗的全量，整个替换，from 之前的不知道，不能当成 0。
// sampled_ms 是读的时候这次运行开始了多少毫秒，和 to 同一次取的（sampled_ms / 1000 == to），宿主拿它对准下一个整秒
// 去读、换算到自己的时钟上画平滑的图；取不到时间时不出现。换了 instance 时游标作废，has_since 传 false。upload、download 是这次运行一共的字节，connections 是现在的
// TCP 连接数加 UDP flow 数。和 scepter_groups 一样要和同一个 instance 上的其他调用串行。
char *scepter_traffic(const scepter_instance *instance, bool has_since, uint64_t since, char **err);

// 连接表（docs/design/connections.md）：`since` 之后打开、更新、关闭了的连接，最多 `limit` 条（至少 1 条），
// `with_active` 时附上所有活跃连接的计数。第一次传 0，之后传上一次的 next；换了 instance 从 0 读。
// 用 scepter_string_free 释放；失败返回 NULL，错误写进 *err：
// {"connections":[{"id":7,"network":"tcp","inbound":"tun","source":"172.19.0.1:50000",
//    "destination":"198.18.0.3:443","domain":"example.com","domainSource":"fake-ip","override":"..",
//    "resolved":{"ips":["1.2.3.4"],"server":"dns"},"rule":"#3 domain=+.example.com","chain":["proxy","hk"],
//    "upload":1200,"download":53000,"start":1733000000000,"phase":"active",
//    "end":1733000005000,"reason":"closed","error":".."}],
//  "next":42,"more":false,"gap":false,"sampled":5000,"active":[[7,1200,53000],[9,80,null]]}
// domain、domainSource、override、resolved、rule、end、reason、error 没有时不出现。phase 是 connecting、active
// 或 closed；reason 是 done、error、closed、idle、network-changed、reloaded、stopped。download 为 null：没法按这条连接算
// （共用通道的 UDP flow）。gap：since 之后有关闭记录被挤掉了。active 是 [id, upload, download]，按 id 排；
// sampled 是读的时候这次运行开始多久了（毫秒，同 scepter_stats 的 uptime_ms），算每条连接的速度用。
char *scepter_connections(const scepter_instance *instance, uint64_t since, uint32_t limit, bool with_active,
                          char **err);

// 请求关闭一条连接（TCP 连接或 UDP flow）：受理了返回 1，没有这条活跃的连接返回 0，`instance` 为 NULL 返回 -1。
// 受理不等于已经关闭：连接结束后出现在 scepter_connections 的关闭记录里（reason 为 closed）。
int32_t scepter_close_connection(const scepter_instance *instance, uint64_t id);

// 请求关闭现在所有的连接，返回受理了几条；`instance` 为 NULL 返回 -1。之后新来的连接不受影响。
int64_t scepter_close_all_connections(const scepter_instance *instance);

// 停止，然后释放 `instance`。会阻塞，不要在主线程、内核的回调里调用。
// 内核已经因为出错停下（on_exit 已调用）时也要调用它来释放（在 on_exit 之外的线程上）。每个 instance 只能调用一次。
// 停止的顺序：
// 1. 调用之前，扩展停止发起新的读，确认没有正在执行的 scepter_tun_input（比如在输入队列上同步走一次），
//    之后不再调用它；还没回来的 readPackets 不用等（回来时发现这一轮已经结束就丢掉）。
// 2. 内核关掉包流：之后 scepter_tun_input 返回 CLOSED；等正在执行的 write / resume 回调返回。
// 3. 内核停下来，最多等几秒；停不干净也返回（回调已经关掉了）。
// 4. 返回之后不会再调用 write、resume、on_exit。这时扩展才能释放数据面句柄（scepter_tun_port_free）和回调的 ctx。
void scepter_stop(scepter_instance *instance);

void scepter_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif
