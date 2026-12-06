# iOS 策略页

把 PharosPro 里打磨过的策略组页面（`PharosPro/Pharos Pro/Policy.swift`）搬到 Scepter，换掉隧道页里临时的分组区。
界面、动画和 PharosPro 一致；数据换成 `TunnelController` 里真实的分组（[groups.md](groups.md) 7.1），去掉 mock。

## 1. 范围

保留 PharosPro 的全部界面：

- 四种显示方式：列表（默认，可展开）、卡片、小卡片、标签。右上角菜单切换，`@AppStorage` 记住。
- 卡片、小卡片点开是浮动面板：卡片四个角各自按弹簧飞到面板的四个角（`CornerFlight`，Heckbert 方形到四边形的投影），
  图标在卡片、面板之间共享移动（小卡片的标题跟着图标走，普通卡片的标题原地淡出），关闭时落回网格里的卡片
  （落点视图在滚动内容里，滚动中也对齐）。关键帧按 120 Hz 采样，请求 80–120 Hz；`Scepter/Info.plist` 的
  `CADisableMinimumFrameDurationOnPhone` 让 iPhone 的 ProMotion 屏也能跑到 120 Hz，实际刷新率由系统决定。
- 「液态玻璃面板」开关：面板飞出时卡片底色溶解成玻璃。
- 打开面板时把当前节点滚到中间，只在第一次有了视口尺寸时定位一次，之后的刷新不抢滚动位置。
- 降低动态效果时不做动画。

删掉的：mock 数据、随机测速、`SeededGenerator`、本地算当前节点和嵌套分组延迟的 `syncNestedGroups`（这些都由内核给出）。

## 2. 数据

### 2.1 内核：成员的出站类型

节点卡片第二行显示协议（Trojan、SOCKS5……）或分组种类（手动选择……）。内核的两份 JSON 都加上成员的 `type`：

- `scepter_groups`：`MemberInfo` 加 `type`，节点是配置里的 `type`（`direct`、`socks`、`trojan`），分组是分组种类。
- `scepter_config_groups`：`members` 从 tag 数组改成 `[{"tag": "auto", "type": "url-test"}]`。

两边是同一个字段，App 解码到同一个 `MemberState.type`。

### 2.2 App：显示模型

`PolicyGroup` 是 `GroupState` 加上显示需要的派生值，纯函数从 `[GroupState]` 算出来，不存状态：

| PharosPro | Scepter |
|---|---|
| `name` 作为 ID | `tag`。ID 用 `Data(tag.utf8)`：tag 按字节区分（`Groups.swift`），`String` 的 `==` 会把规范等价的两个 tag 当成一个 |
| `PolicyGroupType` | `type` 字符串映射：selector 手动选择、url-test 自动测速、fallback 自动回退、load-balance 负载均衡 |
| 本地算 `currentNode` | `selected`；load-balance 没有当前节点（`selected` 只是下一个轮询候选），和 PharosPro 一样显示可用数；离线预览里自动分组没有 `selected`（没有测试结果，不算选择），都显示成没有选中 |
| `NodeLatency` 未测速 / 超时 / 毫秒 | `state` unknown 不显示 / down「失败」（红）/ up 毫秒，颜色阈值不变 |
| 嵌套分组成员的延迟 | 父分组按自己的测试条件测出的（`members[i]`），不再从子分组镜像 |
| 嵌套 load-balance 成员显示「N 可用」 | 同：在分组列表里按 tag 找到那个分组，数它自己 up 的直接成员 |
| 可用数 | up 的成员数；没有任何健康结果（全是 unknown，比如离线预览）也不显示，不说「0 可用」 |

### 2.3 操作

- 点节点：只有 selector 能点，调 `TunnelController.select(group:member:origin:)`，`origin` 是渲染这一行时分组的来源
  （哪一次运行，或者哪份配置的预览），和现在显示的对不上就不执行（[app-ipc.md](app-ipc.md) 3.2）。
  受不受理由 `TunnelController` 决定（预览加载前、启动中、连接中不受理；同一次运行在线校准中受理并排队，见 app-ipc.md 5.4），
  节点卡片的样子不随它变。在线切换的回复里直接带着新快照；
  外层自动分组由内核异步重新算，App 过 0.5 秒再补读一次，父分组的延迟和自动选择跟上。
- 测速：见 2.4。显示的是运行中的分组时才有测速按钮（校准中也在，点了排队），离线预览里没有。离线预览里成员都没测过，不显示延迟。
- 下拉刷新：`TunnelController.refresh()`。

### 2.4 测速

**内核测完一轮再回复，App 不轮询；成员的结果整轮一起换。**

1. **内核按轮发布结果。** 健康表每测完一个成员就记一个结果（路由、自动选择实时用它），但快照（`scepter_groups`）不直接读健康表：
   每个分组有一份"已发布的成员结果"，调度器在这个分组一轮测完时（它和它经过的子组都不忙，和重新计算选择同时）整份换掉。
   所以任何时候读到的快照都是完整的上一轮，测到一半刷新（回前台、切换的回复、补读）也不会一半新一半旧；
   中断的一轮不发布，旧结果照旧显示。内核自己的定时测试也一样。
2. 点测速：这个分组记成"正在测"（带编号），**只有测速按钮转圈**（列表展开行、面板、标签模式工具栏里这个分组的按钮）；
   成员、分组的状态照旧显示上一轮的。同一个分组测着时再点不会重复测（多个窗口也一样）。
3. App 的 `.probe` 带着这次运行的身份，排在之前点的切换后面发出（否则可能测到切换前的节点），发出去就放行后面的命令：
   测一轮要几秒到几十秒，不能挡住切换。回复用回调接，不留等待中的任务，最多等 120 秒。扩展调 `scepter_probe` 带上完成回调，**先不回复**。
4. 内核这一轮测完、发布了结果并按新结果重新算过选择后调回调（groups.md 6.3「手动」）。回调回到扩展队列后核对还是不是这一次运行，
   是就取一份快照回复；调度器停了、运行换了回复「中断」。
5. 结束：不管结果如何按钮都停止转圈。完成时采用回复里的快照（比现在显示的旧就丢掉），新的一轮结果一起出现；
   中断、出错、超时不另外报错，成员照旧是上一轮的。离开 connected、换了一次运行（或者换成离线预览）时按钮也停止转圈。
   迟到的回复只认自己那一次的编号，不会停掉后来那次的转圈。

### 2.5 状态和错误

PharosPro 没有这些，用最少的系统控件补上，不改动原有的卡片和面板：

- 导航栏副标题（`navigationSubtitle`）：只写持续的状态——运行中导入了新配置时显示「新配置下次启动时使用」
  （运行配置的摘要和磁盘上的不一样）。连接中、断开中、同步中这些过渡状态不写，一闪而过只会打扰（见 app-ipc.md 5.4「页面不闪」）。
- 没有分组时显示 `ContentUnavailableView`：没导入配置、配置里没有分组，或者读取失败（显示错误和「重试」）；
  第一次还没读到时什么都不显示，读到了直接出内容。
- 分组的提示（`policyNotices(.groups)`，`PolicyNoticeList`）放在列表最上面；网格、标签模式同样在内容最上面。
  归属和清除见 [app-ipc.md](app-ipc.md) 5.6：分组的切换失败（红）；「本轮已切换，但没能保存」（橙，读取成功也不清掉）；
  没同步上、显示的是之前的状态（橙，两边都显示）；选择文件坏了（橙）。出站模式的提示在首页的警告按钮里。**一次读取失败不会清空列表、也不会标红。**
- 打开的面板对应的分组不在了（另一个窗口换了配置），或者布局换了，就收掉面板，页面不会一直不能点。

配置、VPN 状态在 `ScepterApp` 里读（打开、回到前台调 `resume()`，进入后台调 `enterBackground()`），首页、策略页、设置页共用，
策略页不依赖首页出现过。回到前台不重读 VPN 配置，只校准状态、刷新分组（[app-ipc.md](app-ipc.md) 5.2）。

## 3. 文件

```
apple/Scepter/Policy/
  PolicyGroup.swift     显示模型（2.2），纯值
  PolicyPage.swift      页面：四种布局、工具栏、状态（2.5）
  PolicyPanel.swift     浮动面板：CornerFlight 动画、共享标题、ProMotion
  PolicyViews.swift     卡片、行、节点网格、标签栏、图标、测速按钮
```

图标用系统的 SF Symbols（PharosPro 用的是 Lucide），不带图标资源。分组图标仍是按名字着色的首字。

`ScepterApp` 的 TabView 加「策略」，隧道页删掉分组区，只留配置和 VPN。部署目标升到 iOS 26（液态玻璃、`safeAreaBar`、
`scrollEdgeEffectStyle`）。
