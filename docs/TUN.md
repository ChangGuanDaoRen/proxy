# TUN全局接管（独立分流引擎）

> 适用版本：本仓库`tun/`包 + `rules.py` + `adapters.py`（2026-12-14实施；2026-12-15 修正预检只读与进程/路由校验）
> 引擎：`kernels\singbox\sing-box.exe`（实测1.13.13，`with_gvisor`）
> 审计与实测依据见 [`docs/AUDIT-TUN.md`](AUDIT-TUN.md)

## 1. 它是什么，不是什么

```
应用流量 → Windows 路由表 → TUN 虚拟网卡（172.19.0.1/30）
                                   ↓
                          分流引擎 sing-box（独立实例）
                                   ↓ 统一规则
                   ┌───────────────┼───────────────┐
                DIRECT           PROXY            BLOCK
                   │               │               │
                物理网卡    127.0.0.1:17890      直接拒绝
                                   ↓
                         当前出口内核（你自己选的那个）
                                   ↓
                              远端节点
```

- **是**：一个与「出口内核」解耦的接管层。出口内核换了，只要端点还是`127.0.0.1:17890`，
  TUN网卡、路由、规则都不用动。
- **不是**：不是给某个内核加`tun:`配置，也不要求你把出口内核换成sing-box。
  如果你把sing-box选成出口内核，那就有**两个独立sing-box实例**：
  一个负责接管（配置`runtime\tun\engine.json`，clash_api 9091），
  一个负责出网（`runtime\run\*.json`或`runtime\active\*.json`，端口17890）。
  两者进程、配置、端口互不相同。

## 2. 启用前必须满足（缺一不可，缺了会明确报错而不是「假装启动」）

| 条件 | 为什么 | 怎么确认 |
|---|---|---|
| 管理员权限 | 建TUN网卡需要令牌 | 管理员启动器`启动面板.cmd`（Win+R`go`）会请求UAC提权；普通权限启动器`启动面板-普通权限.cmd`不请求UAC，此时TUN预检的`admin`项与面板「面板权限」一栏会如实显示未提权并拒绝启用；`tun.preflight`的`admin`项可确认 |
| `wintun.dll` | sing-box、mihomo、xray的Windows TUN都靠它建网卡，二进制里只有动态加载引用 | dll放在`kernels\singbox\`（与exe同目录）；架构要与exe一致（本机`sing-box.exe`是 **386**） |
| 引擎≥1.12 | 配置用了`action=sniff`与`default_domain_resolver` | `sing-box.exe version` |
| 出口内核在跑 | TUN只是把流量交给本机的一个socks5/http端口（默认`127.0.0.1:17890`） | 面板「代理对象」页或`tun.preflight`的`outlet`项 |
| 内核愿意暴露本地入站 | 端口由程序内部决定的内核（psiphon这类）会在启动后自动识别；识别不到就明确报错 | 启用时的`warnings`里会写「已识别本地入站127.0.0.1:N」或「没识别出可用本地代理」 |
| clash_api端口空闲 | 默认9091（**不用9090**，那是节点池的） | `tun.preflight`的`api_port`项 |

预检命令（面板里点「预检」，或直接调API）：

```
POST /api/action  {"action":"tun.preflight"}
```

返回里`checks[]`每项都有`ok`、`detail`、`required`；`failed[]`是必须解决的那几项。

## 3. 启动与提权

- 管理员方式：Win+R输入`go`回车，或双击`启动面板.cmd`——脚本先用`fltmc`探测令牌，未提权就以
  `Start-Process -Verb RunAs`重新拉起自己（一次UAC确认），再前台跑面板；
- 普通权限方式：双击、或用命令行运行`启动面板-普通权限.cmd`——不请求UAC、不提权，面板直接用当前令牌启动；
- **两种方式的分工**：普通权限下系统代理、浏览器对象仍可使用；TUN必须具有管理员权限，
  普通权限下点TUN卡片或`启用 / 关闭 TUN`时，预检会明确报「管理员权限」不通过并说明需要以管理员重开面板，
  不会误报成wintun、引擎或出口故障；
- 管理员启动器点UAC的「否」不会留下半成品：面板未启动，系统代理保持原样；
- 面板窗口标题会带`[administrator]`（管理员启动器）或`[standard user]`（普通权限启动器），
  卡片里「面板权限」一栏也会显示是否已提权；
- 已有一个面板在跑时（8801被占），新实例会直接拒绝启动并提示，不会与旧面板抢`state.json`。

## 4. 面板操作

「代理对象」页底部有一张默认收起的 **TUN 全局接管与诊断** 卡片（`#tun-diag`）：

- **点 TUN 卡片不会直接启用**：先读 `/api/tun` 拿当前状态；没在跑就调 `tun.preflight`
  做只读预检，把逐项结果（管理员权限 / wintun.dll / 引擎 / 管理端口 / 残留网卡 / 出口入站）
  放进确认框，逐条列出「通过 / 不通过」与具体原因；
- **预检不通过时确认按钮不出现**，只显示要先处理哪几项，不发启用请求；预检严格只读（见下）； 
- **预检是只读承诺**：只查权限、`wintun.dll`、引擎/版本、端口、网卡、出口，不会调用 `netsh` 禁用网卡、不改路由/系统代理。
  发现残留网卡只把 `adapter_clean` 标为不通过并提示；清理请点「清理残留」（`tun.recover`），
  它会先按「引擎映像+创建时间」核对进程身份，确认进程不在才去禁用残留网卡。
- **确认框写明这是全局接管**：整台机器的流量进 TUN 虚拟网卡（命令行、游戏、WSL 都算），
  不是只代理浏览器；关闭时同样先确认，并说明关闭后系统代理保持你原本的设置；
- 卡片与「启用 / 关闭 TUN」按钮走同一个流程（`tunCardFlow()`），不存在两套启停逻辑；
- 诊断卡片里状态常显：接管状态、引擎与网卡、面板权限、出口内核与端点、出口能力/UDP、
  规则条数与警告、DNS、上次失败原因；技术字段默认折叠在卡片里，不抢占首屏。

| 按钮 | 作用 |
|---|---|
| **启用 / 关闭 TUN** | 与点卡片同一流程：先读状态 → 启用先预检 → 确认后才发请求 |
| **预检** | 只读检查管理员令牌、wintun.dll、引擎版本与端口、出口入站；发现残留网卡只报告，不启/不禁任何进程或网卡；结果同时写进诊断区 |
| **兼容性矩阵** | 每个内核的 TCP、SOCKS5、HTTP、SOCKS5 UDP、IPv4、IPv6、进程绕过状态与依据（鼠标悬停看依据原文） |
| **清理残留** | 停残留引擎（先核对进程身份）、确认后才禁残留网卡、核对残留路由与 IPv4/IPv6 默认路由，把状态复位成 `off`（等价于 `tun.recover`） |

关闭同理：停引擎（核对映像+创建时间后 taskkill，检查返回码并回查进程）→ 等网卡消失 →
查网卡残留路由并比对 IPv4/IPv6 默认路由（网关+接口；metric 仅展示；网卡已消失/禁用且无 TUN 残留时，换网络导致的网关变化不算残留）→
只有全部确认才写`off`，否则状态写`degraded`并保留 PID/现场与问题列表（探针读不到一律当未知，不当成功）。
启用时会先还原系统代理（HKCU回到你原本的值，并回读核对；失败则中止启动），
再启动出口内核（如果不满足）与接管引擎，最后校验网卡与默认路由。
两个动作都在常驻进度条里显示阶段与已过秒数，重复点击会被拒绝而不是发第二个请求。

API动作（`POST /api/action`）：

| action | 参数 | 说明 |
|---|---|---|
| `tun.status` | — | 运行态（含探针结果，2.5秒缓存） |
| `tun.preflight` | `preset_id?` | 逐项预检 |
| `tun.enable` | `on: bool` | 启停并记住意图（只改`tun.enabled`，不动代理对象选择） |
| `tun.start`、`tun.stop` | `preset_id?`、`reason?` | 只切运行时，不写配置 |
| `tun.outlet` | `preset_id?` | 出口内核换了以后同步（端点不变则什么都不做） |
| `tun.recover` | — | 收拾上次残留（停引擎、禁网卡、核对路由）并复位成`off` |
| `tun.explain` | `conn: {domain,ip,port,network,process_name}` | 解释一条连接会被分到哪 |
| `tun.adapters` | — | 兼容性矩阵 |

`GET /api/tun`是状态 + 矩阵的合并视图。

## 5. 配置（`config.json`的`tun`段）

未启用（`enabled=false`）时**行为与旧版完全一致**：不建网卡、不改路由、不碰系统代理。

所有布尔字段（`enabled`、`auto_route`、`strict_route`、`dns_hijack`、`ipv6`、`exclude_private_networks`、`fakeip`、`use_builtin_rules`、`recover_on_start`）缺失时采用下表/示例中的既有默认值；字段存在时必须是严格 JSON 布尔 `true`/`false`，拒绝字符串 `"true"`/`"false"`、数字 `0`/`1`、`null`、列表和对象。非法值不会静默转成默认值：保存配置前校验失败并保持内存配置、`config.json` 与运行状态不变；用户规则 `rules[].enabled` 缺失默认 `true`，存在时同样必须是严格布尔。加载到手工改坏的非布尔 `recover_on_start` 时不会按真值猜测，明确记录并跳过 TUN 状态恢复。

```json
"tun": {
  "enabled": false,
  "engine": "sing-box",
  "exe": "kernels\\singbox\\sing-box.exe",
  "work_dir": "kernels\\singbox",
  "address": "172.19.0.1/30",
  "interface_name": "proxy-tun",
  "mtu": 1500,
  "stack": "mixed",
  "auto_route": true,
  "strict_route": false,
  "dns_hijack": true,
  "ipv6": true,
  "exclude_private_networks": true,
  "udp": "auto",
  "dns_local": "223.5.5.5",
  "dns_remote": "8.8.8.8",
  "api_port": 9091,
  "default_policy": "proxy",
  "use_builtin_rules": true,
  "recover_on_start": true,
  "rules": []
}
```

| 字段 | 含义 | 注意 |
|---|---|---|
| `address` | TUN网卡地址（`/30`以内） | 与现有网段冲突时改这里，例如`172.23.0.1/30` |
| `interface_name` | 网卡名 | 只允许字母、数字、下划线、点、短横线（最长 64），防止拼进 PowerShell 探针命令时注入；改中文名会被拒绝校验 |
| `stack` | `mixed`、`system`、`gvisor` | `sing-box check` **不校验**这个值，写错由本项目`validate()`拦 |
| `auto_route` | 自动加路由 | 关掉后TUN不再接管默认流量，需要你自己写路由 |
| `strict_route` | 更严格的防泄漏 | 需要时再开，开错会导致本机回环/内网异常 |
| `dns_hijack` | 劫持53端口并走规则选DNS | 关掉后应用自带DNS的解析不会按规则走 |
| `fakeip` | **默认开启**：被代理的域名在DNS层返回假地址（`198.18.0.0/15`，IPv6用`2001:2::/48`），应用连假地址时按真实域名出网，由出口节点解析 | 实测必要性：按本地解析出的IP拨号时，节点会断开（google报SSL EOF），把域名交给节点就正常；关掉后此问题会重现 |
| `dns_remote_type` | 远端DNS的传输：`tls`（默认，DoT853）、`udp`、`https` | 纯UDP经socks中继时AAAA查询会超时（A正常），DoT两种都正常 |
| `ipv6` | 是否接管IPv6（**2026-12-14起默认开启**） | 开着时TUN同时挂`172.19.0.1/30`与`fdfe:dcba:9876::1/126`，v6流量也进规则；宿主没有v6出口时，被代理的v6连接会失败，v4不受影响 |
| `udp` | `auto`或`block` | 出口内核**明确不支持**UDP时（如naiveproxy），本次启用会自动改成`block`并在`warnings`里说明；「未验证」的仍按原值，只提示风险。`block` 只拒绝本来会走 proxy 出口的 UDP：每条 proxy 规则原位置插入同条件 UDP reject 并把该规则收窄为 TCP；direct/block 规则、exclude 防环层与 DNS 劫持保持原优先级，默认 `direct` 时未匹配 UDP 仍直连，默认 `proxy` 时末尾兜底拒绝 |
| `api_port` | 引擎clash_api端口 | 默认9091；**不要设成9090**（节点池占用） |
| `default_policy` | 都不命中时怎么办：`proxy`（白名单直连）或 `direct`（黑名单代理） | 本机 2026-12-14 起用 `direct`：默认直连，只有列出的域名走代理；改回 `proxy` 即恢复「国内直连、其余走代理」 |
| `use_builtin_rules` | 是否用内置域名表与国内网段表（严格布尔） | 关掉后只剩强制排除层 + 你的规则 |
| `recover_on_start` | 启动时是否执行 TUN 状态恢复（严格布尔） | 非法非布尔值不会被当 true，会记录并跳过恢复 |
| `rules` | 用户规则（见下） | 字段写错会**拒绝保存**，不会静默丢掉；`rules[].enabled` 缺失默认 true，存在必须为严格布尔 |

### 4.1规则格式

```json
{"id": "my-1", "enabled": true, "action": "direct", "tier": "user",
 "domain": ["exact.example.com"],
 "domain_suffix": [".example.org"],
 "domain_keyword": ["ads"],
 "ip_cidr": ["1.2.3.0/24", "2001:db8::/32"],
 "port": [8080], "port_range": ["1000:2000"],
 "network": ["tcp", "udp"],
 "process_name": ["steam.exe"], "process_path": ["C:\\Games\\x.exe"],
 "note": "注释"}
```

- 同一规则里**多个字段是「且」**，字段内多个值是「或」（与sing-box语义一致）；
- 优先级：`exclude`（代码内置，不可覆盖）> `user`（`tun.rules`按顺序）> `builtin`（域名表 + 国内网段表）> `default_policy`；
- `tier`一般不用手写，用户规则一律按`user`处理。

### 4.2内置的强制排除层（不可关闭）

| 规则 | 内容 | 目的 |
|---|---|---|
| `exclude-loopback` | `127.0.0.0/8`、`::1/128`、`169.254.0.0/16`、`fe80::/10`、`224.0.0.0/4`、`ff00::/8`、`255.255.255.255/32` | 回环与链路本地不进TUN |
| `exclude-private` | `10/8`、`172.16/12`、`192.168/16`、`100.64/10`、`fc00::/7` | 局域网与内网服务继续可达 |
| `exclude-outlet` | 当前出口内核exe的进程名 | **防路由循环**：内核连远端节点那条连接不能回进TUN |

## 6. 各内核兼容性（结论 + 依据）

| 内核 | 本地入站 | TCP | HTTP | SOCKS5 UDP | 能不能当TUN出口 |
|---|---|---|---|---|---|
| sing-box | mixed 17890 | 实测 ✅ | 实测 ✅ | 实测 ✅ | 可以（完整兼容） |
| 节点池 | mixed 17890 | 有依据 | 有依据 | 同引擎未单独实测 | 可以（UDP标未单独实测） |
| clash-meta | mixed-port | 有依据 | 有依据 | 未实测 | 可以，UDP未验证 |
| xray | socks 1080 + http 1081 | 有依据 | 有依据 | 配置显式`udp:true` | 可以，UDP未实测 |
| hysteria v1 | socks5 1080 | 有依据 | 不支持 | 配置`disable_udp:false` | 可以，仅SOCKS5 |
| hysteria2 | socks5 1080 | 有依据 | 不支持 | 未验证 | 可以，UDP存疑 |
| naiveproxy | `socks://` | 有依据 | 未验证 | **不支持**（协议只带TCP） | 可以，但UDP必然失败 |
| juicity | `listen` | 有依据 | 未验证 | 未验证 | 可以，属最低证据档 |
| mieru | `socks5Port` | 有依据 | 不支持 | 未验证 | 可以，UDP存疑 |
| shadowquic | `inbound.type=socks` | 有依据 | 不支持 | 未验证 | 可以，UDP存疑 |
| psiphon | 端口由程序内部决定 | 未验证 | 未验证 | 未验证 | 可以试：启用时先启动它再按实际监听端口握手识别，识别不到就报错（本机未实测） |

分流清单：内置的「国内直连」域名表内嵌在 `rules.py`（`DOMESTIC_SUFFIXES`，**327** 条去重后，
覆盖门户、视频、电商、支付、云、AI、游戏、政务、银行、快递、CDN 等常见站点）；强制代理表 `FORCE_PROXY_SUFFIXES` 14 条。

**按 IP 直连的国内流量**由 `CN_DIRECT_CIDRS` 覆盖（2026-12-14 新增）：QQ、微信这类客户端用私有协议直连 IP，
不带 SNI/Host，域名规则命不中，以前会落兜底被送进代理而反复断线。sing-box 1.12 起没有 geoip，
所以这张表是**手工维护的主要国内网段**，不是全量 geoip；新增服务商要人工补。
边界：**按域名判**，纯 IP 连接（应用里写死 IP、无 SNI 的连接）没有域名可匹配，仍会走代理。

准入规则：**只要它肯在本机开一个 socks5 或 http 入站，就能当TUN出口**（TCP 一定可用）；
UDP 能不能过则完全看它是否支持 SOCKS5 UDP ASSOCIATE，与「它是不是好内核」无关。
能力表里没登记的新内核不会被判死：按预设声明的入站协议先试，并在警告里标「未验证」。
端口由程序内部决定的内核（psiphon）走另一条路：先启动，再用 netstat 找出它的监听端口，
逐个做 SOCKS5 或 HTTP 最小握手，识别到谁的端口就用谁；识别不到就明确报错，绝不猜。

「有依据」= 仓库里的配置文件或官方文档明确写了，但本机没跑过；「实测」= 2026-12-14本机跑过并留有读数。
面板的适配器矩阵会把每一项的依据原文显示在鼠标悬停里。

## 7. 启用后怎么验（按顺序，每步都要有读数）

1. **网卡**：`netsh interface show interface name=proxy-tun`返回0，
   `netsh interface ipv4 show addresses name=proxy-tun`里能看到`172.19.0.1`；
2. **路由**：`route print -4` → `0.0.0.0/1`、`128.0.0.0/1`指向TUN网卡的接口号，
   原来的`0.0.0.0/0`仍然指向物理网关（默认路由**不该**被删）；
3. **直连规则**：`curl -s --noproxy '*' http://www.baidu.com`应能通，且该请求不出现在引擎日志里；
4. **代理规则**：`curl -s https://www.google.com`应经出口内核出网（引擎日志有connection记录）；
5. **拦截规则**：加一条`{"action":"block","domain_keyword":["example-block"]}`，请求应立即失败而不是超时；
6. **DNS**：`nslookup www.google.com`得到的是经代理解析的结果；`nslookup www.baidu.com`走本地DNS；
7. **IPv6**：`netsh interface ipv6 show addresses name=proxy-tun`里能看到`fdfe:dcba:9876::1`；
   `nslookup www.google.com`应同时给出`198.18.x.x`与`2001:2::x`（fakeip）。
   **能不能真的走v6出网取决于出口节点有没有v6**：本机实测`ipv6.icanhazip.com`报SSL EOF，
   而`api64.ipify.org`走v4成功（137.175.82.40）——那是节点侧没有v6，不是TUN没接管；
8. **局域网**：`ping 192.168.x.x`与`ping 10.23.0.1`仍通；
9. **热切换**：在「原有内核」页点另一个内核 → TUN状态仍是`running`、`switches`计数 +1（协议变化时）、网卡名与地址不变；
10. **异常恢复**：任务管理器结束`sing-box.exe` → 面板`tun.status`变`degraded`并给出原因；
11. **关闭**：点「关闭TUN」→ 状态`off`、`adapter_present=false`、
    `route print -4`的默认路由与启用前的`routes_before`一致。

## 8. 故障排查

| 现象 | 先看哪里 | 常见原因 |
|---|---|---|
| 预检`admin=false` | 面板是用普通权限启动器启动的 | 用管理员启动器`启动面板.cmd`或「以管理员身份运行」重开面板；TUN不能降权限跑。普通权限下系统代理/浏览器对象不受影响 |
| 预检`wintun=false` | `kernels\singbox\`里没有dll | 从wintun.net取对应架构（本机386）放进去 |
| 预检`outlet`不过 | 17890没在听 | 先在「代理对象」页选一个对象或手动启动内核 |
| 预检`adapter_clean`不过 | 上次异常退出的残留网卡（预检只报告不清理） | 点「清理残留」或调 `tun.recover`（会核对进程身份后再禁网卡）；仍不行看第9节 | |
| 启动后立刻`error` | `runtime\tun\engine.log`最后15行会直接写进`last_error` | 常见：dll架构不匹配、地址冲突、配置被`check`拒 |
| 启用后无法上网 | `tun.status`的`warnings`、`routes_now` | 出口内核端口没通；UDP未验证；规则把目标判成block |
| 关闭后没网 | `tun.status.last_error`、`routes_now` | 网卡残留或默认路由未回落（状态会是`degraded`，不会谎报`off`） |
| 切内核后TUN断了 | `switch_kernel`返回里的`tun`字段 | 新内核没有本地入站（如psiphon）→ 会自动保留原出口，不会静默替换 |

日志位置：`runtime\tun\manager.log`（管理动作）、`runtime\tun\engine.log`（引擎输出）、
`runtime\panel.log`（所有动作都会带`TUN:`前缀转一份）。

## 9. 异常与恢复语义（不假装成功）

| 场景 | 现在的行为 |
|---|---|
| 正常关闭 | 核对映像+创建时间后停引擎 → 等网卡消失（最多12s）→ 检查残留路由并比对 IPv4/IPv6 默认路由（网关/接口；metric 仅展示；网卡已回收且无 TUN 残留路由时允许外部网络切换）→ 全部通过才写 `off` |
| 引擎异常退出 | 面板轮询时发现进程不在（`running/stopping` 才触发；`starting` 不会被误判）→ 状态 `off/degraded` + 原因；**不会**显示「运行中」 |
| 进程身份不符 / 读不到身份 | 绝不 `taskkill`，也不禁用它正在使用的网卡；保留 PID/EXE 记录与错误，状态 `degraded` |
| 网卡残留 | 仅在进程确认终止后才处理：先等 Wintun 自行销毁；仍存在时用 `Get-NetAdapter` 区分 `enabled`/`disabled` 并核对归属（启动记录或 `SWD\Wintun` 设备身份），确认属于本项目才尝试 `netsh interface set interface admin=disable`；设备仍在但已确认禁用且无残留路由按安全回落处理；身份不匹配/未知/禁用后仍启用或有路由残留 → `degraded` |
| 启动前无路由快照 | IPv4（`tun.ipv6=true` 时含 IPv6）默认路由读不到或在可比较基线建立前拒绝启动，不 spawn 引擎、不改网络 |
| 启动失败回滚 | 每次尝试失败先看 `_stop_proc` 结果：进程未确认终止（身份未知/taskkill 失败/仍存活）立即进 `degraded`、保留 pid/映像/创建时间/配置、不重试、不禁网卡；确认退出且现场清理通过才允许冷启动重试一次，两次都清理通过但未建出网卡才回 `off`；第一次日志另存 `engine.log.attempt1` |
| 面板崩溃或被强杀 | 下次启动 `tun.recover()`：进程还在就接管状态；进程没了才**自动收拾**（核对身份停残留引擎、禁残留网卡、核对残留路由与默认路由）回到 `off`，收拾不干净才写 `degraded`。**`tun.recover` 只做接管/清理，不等于重新启用 TUN** |
| 上次失败后想重来 | 直接点 TUN 卡片：`start()` 会先清理现场再启动（清理结果不干净则拒绝启动）；也可点「清理残留」或调 `tun.recover` |
| 系统重启（开机自恢复脚本） | 与 Core 的 `tun.recover` 分工不同：`recover.py` 拉起面板和出口内核后，按**新版完整配置**的 `tun.enabled` 判断——`true` 时调用 `tun.enable` 并用 `tun.status` 确认最终 `state=running`（失败返回非零），`false` 时不要求 TUN running；旧 `tun_enabled=true` 首次迁移带 `_migrated_from=tun_enabled` 标记，**首次不会自动启用 TUN**；用户通过面板明确启用成功并落盘后清除该标记，之后重启按新版 `tun.enabled=true` 正常恢复 |
| 配置生成/校验失败 | 直接返回错误，不拉起进程，不改任何网络状态 |
| 出口内核起不来 | 在 `tun_ctx` 阶段返回错误，TUN 不会启动（避免「接管了却无处转发」）；回滚失败会在结果里列出 |
| 出口热切换失败 | 先尝试 clash_api；失败且 `restart=True` 时受控重启（先 `stop` 再 `start`），会短暂断流；旧内核终止失败则取消切换 |
| 系统代理还原失败 | `Core.stop()` 在关闭内核前必须中止后续动作，保留 `system_proxy_modified` 与记录，不谎报已关闭 |

人工排障顺序（只读）：`tun.status`（看 `state`/`last_error`/`routes_before`/`routes_now`）→
`runtime\tun\manager.log`、`engine.log` → `route print -4` 与 `Get-NetRoute -DestinationPrefix '::/0'`（比 gateway/interface，metric 仅用于展示）。
引擎进程终止失败时确认任务管理器里是否仍有其 PID，清理前先点「清理残留」；
**不要在进程还活着时手动禁用 `proxy-tun`**，那会直接断掉引擎流量。

**本项目从不修改系统DNS**（只改HKCU的代理键，Python也不写`netsh`的DNS设置），
所以「关闭后恢复DNS」不需要也没做额外动作 —— 这一点必须讲明，而不是假装有DNS快照。

## 10. 与旧功能的关系（回归）

- 系统代理模式：`_apply_scope`在TUN运行时会跳过HKCU与浏览器拉起，
  未启用TUN时一行都不变；
- 内核启停、切换、更新、节点池：行为不变；TUN运行中换内核走`stop_kernel_only`，
  不再走`stop()`（否则会把TUN一起掀了）；
- 旧配置：没有`tun`段的`config.json`会在加载时自动补全并备份快照；
  旧`tun_enabled=true`迁移成`tun.enabled=true`并带`_migrated_from=tun_enabled`标记，**首次不会**因此自动接管系统流量；
  只有用户在面板明确启用 TUN 且配置保存成功后才会清除该迁移标记，此后重启按新版 `tun.enabled=true` 语义恢复。

## 11. 测试

```bat
python -m unittest discover -s tests -v     :: 全部单测（无 sing-box/无 kernels 配置的用例会自动跳过并计入 skipped）
python smoke.py                             :: 冒烟，含「TUN 配置过官方校验」与「网卡残留」检查
```

2026-12-18 第五轮复核：本机 Python 3.13.17 与隔离临时 Python 3.10.22 全量 unittest 各 679 项通过（新增 heal_exit PUT 超时/GET 重试/恢复补偿与 unknown 状态、core runtime 状态一致性、pool_select tag 类型严格拒绝、禁用/删除 manual_tag 清理与 build_pool 一致性、TUN 全布尔字段/规则 enabled 严格校验与 recover_on_start 非法跳过用例）；
干净无 config.json 副本全量 unittest 679 项通过（8 项因无 kernels/sing-box 条件 skip）；本机运行面板 `smoke.py` 37 项通过；
在剥离 `kernels/`、`runtime/`、`config.json` 的干净副本上按 CI 方式拉起 `server.py`（隔离端口 18801）后 `smoke.py` 30 PASS / 0 FAIL（无 kernels/runtime 的 4 项按设计 SKIP）。

**仍需真机管理员会话逐条验收**：真机建网卡与路由回落、进程身份创建时间真实查询、clash_api 热切换、引擎崩溃检测的完整步骤见第7节。
