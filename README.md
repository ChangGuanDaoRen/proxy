# proxy（Windows 本地代理管理器）

Windows上用的本地代理管理器：一个面板管多个代理内核（clash-meta、sing-box、xray、hysteria、naive、juicity、mieru…），
统一出口端口、统一TUN分流，外加一个可选的系统代理（固定端口）与**独立于出口内核的TUN全局接管层**。
纯Python标准库，无第三方依赖（TUN引擎用仓库里已有的sing-box二进制）。

## 它解决什么问题

- **多内核切换**：11个预设，换内核不用改浏览器、不用改系统代理。
- **统一端口**：所有内核都监听`127.0.0.1:17890`，客户端只认这一个端口。
- **TUN分流（黑名单，2026-12-14 起本机默认）**：只有列出来的境外域名走统一端口，其余一律直连；
  想改成「国内直连、其余走代理」的老姿势，把 `config.json` 的 `tun.default_policy` 改回 `proxy` 即可。
  PAC 已下线，不再有 8767 脚本服务。
- **两阶段拉配置**：从源站拉模板 → 预览 → 确认落盘（写入前自动备份 + 快照）。
- **系统代理可还原**：改之前记住原值，停止时逐字段还原；有幂等标志，不会漏还原。
- **开机自恢复**：`recover.py`依次拉起面板、内核，再做出网自检（可选，需自己建快捷方式/计划任务）；
  当 `allow_lan=true` 时会带 Bearer 令牌调用面板 API，重启旧面板前核对命令行身份/旧 PID 退出/端口释放，
  新面板要监听 PID 匹配且 `/api/state` 健康检查通过才算就绪；`kernel.ensure` 返回 `ok=false` 直接判失败。
  与 `tun.recover` 的分工：Core 的 `tun.recover` 只接管仍在运行的旧引擎或清理已退出残留（回到 `off`），不等于重新启用 TUN；
  `recover.py` 按新版 `tun.enabled` 决定是否恢复 TUN：`tun.enabled=true` 时检查 `tun.enable` 返回值并用 `tun.status`
  确认最终 `state=running`，否则返回非零；`tun.enabled=false` 不要求 TUN running。旧 `tun_enabled=true` 首次迁移只保留标记，
  `recover.py` 不自动启用；用户通过面板明确启用 TUN 且配置保存成功后清除迁移标记，之后重启按新版 `tun.enabled=true` 正常恢复。
  后台以单实例方式拉起 `nodes.py auto`（节点池自动维护，独立日志，不影响代理恢复结论）。
- **TUN全局接管（可选）**：独立sing-box实例把系统流量抓进虚拟网卡，按统一规则分DIRECT、PROXY、BLOCK；
  IPv4与IPv6一起接管；换出口内核不重建网卡。**只要内核能开一个socks5或http本地入站就能当TUN出口**，
  端口由程序内部决定的内核（psiphon）会在启动后自动识别其端口。需要管理员权限与`wintun.dll`，
  未启用时行为与旧版完全一致。详见 [`docs/TUN.md`](docs/TUN.md)。

## 面板交互要点

- **切页不改变任何代理状态**：进入「节点管理」只读状态，不会自动启停节点池；启动/停止只有
  「运行控制」里的那一个按钮。
- **点卡片即生效，按钮是真的按钮**：代理对象卡片可用 Tab 定位、Enter/Space 触发；编辑/删除在卡片
  旁边的独立按钮里（不做嵌套）。不可用的出口内核是真 `disabled`，并写明不可用原因。
- **多选不会互相覆盖**：快速连续点两个浏览器，前端用本地期望状态串行提交，最终以服务端状态为准；
  失败会回滚并把原因说清楚。取消到空＝关闭代理。
- **TUN 必须先预检再确认**：点 TUN 卡片先跑只读预检，逐项显示通过/不通过，预检不过不发启用请求；
  确认框会写明这是「整台机器的流量」，不只是浏览器。关闭同样要确认并展示执行结果。
- **失效本地代理只能人工确认后关**：诊断需连续两次检测到端口无监听且持续 1.5 秒才给出建议；
  确认框把当时展示的 `ProxyEnable` / `ProxyServer` / `AutoConfigURL`（含值是否存在）随确认一起提交，
  后端写入前重新诊断并核对这份快照——期间被别的程序改写、或端口又重新监听，一律取消、注册表零写入。
- **TUN 预检严格只读**：预检只查权限、`wintun.dll`、引擎/版本、端口、网卡、出口，不会启用/禁用网卡或改路由；
  发现残留网卡只报告（`adapter_clean` 不通过），要清理请点「清理残留」或调 `tun.recover`（先核对进程身份再动网卡）。
- **TUN 关闭/复位宁可报 degraded 也不谎报成功**：启动前必须先取得 IPv4（以及 `tun.ipv6=true` 时的 IPv6）默认路由快照，
  读不到就拒绝启动（不 spawn 引擎）；按「进程映像+创建时间」核对后再 `taskkill`；启动建网卡失败时只有确认进程终止且现场清理通过
  才允许冷启动重试或回到 `off`。区分网卡 `absent` / `enabled` / `disabled` / `unknown`：只有核对归属（Wintun 设备身份/启动记录）
  后才允许 `admin=disable`，设备仍存在但已确认禁用且无残留路由按安全回落处理；任一步失败（含身份/状态未知、探针读不到）
  保留 PID/现场与错误信息，进入 `degraded`，不会再去禁用活引擎的网卡。
- **节点池自动维护不覆盖用户设置**：`nodes.py auto` 与 `build()` 按稳定身份（`raw_uri/id`）合并旧库，
  保留 `tag`、`enabled`（已禁用不会自动重新启用）、`remark`、`note`、测速结果与 `meta.manual_tag`；
  `source=manual` 的手动节点即使不在订阅里也会保留，`manual_tag` 仅在对应节点不存在/被禁用/测速不可用时清除并记 `manual_tag_cleared` 原因。
  自动维护在临时目录测速，通过校验后才在跨进程锁内提交 `nodes.json` / `pools/pool.json` / `active/pool.json`：
  进程内失败会按备份回滚旧内容；回滚也失败或进程中途崩溃时保留 `.commit-journal.json` + 备份，
  由启动/下次提交调用 `recover_library_commit()` 识别并恢复或明确报错。**这不是跨崩溃的真正多文件事务**，
  不能宣称任意时刻三个独立文件都原子一致。
  逐源记录 `fetch_status`（`ok`/`empty`/`failed`）、`fetched_at`、`error_type`、`raw_count`（不记 URL/凭据/链接）：
  成功空源按明确清理策略移除旧节点，失败源的历史节点保留并标 `stale`（重新测速，超过 `STALE_TTL_DAYS=7` 不再保留）；
  所有源都失败时拒绝覆盖正式节点库。
- **节点库跨进程锁**：节点操作与自动维护共用 `runtime/pools/.nodes.lock`（Windows `msvcrt.locking`）与单实例 `.auto.lock`；
  拿不到锁会返回明确的「节点库被占用」/`busy` 状态，不静默并发写；每次单文件原子写入用唯一临时文件名。
  `nodes_state` 在同一把锁内一次性读取 nodes/meta/pool 状态并区分 `locked` / `read_error` / `recovery_error`（不把读取失败伪装成空节点库）；
  启动恢复因锁占用状态为 `locked` 时，锁释放后 `nodes_state` 在锁内重新检查 journal 并恢复/刷新状态；真正恢复失败仍保持 `recovery_error`。
  `load_library` 严格校验 meta/nodes/节点成员/tag/enabled/重复 tag 与核心字段，同时兼容旧版纯数组与 `{nodes:[...]}` 结构；
  宽松 `load_nodes/load_meta` 仅保留兼容只读用途，写路径与 `pick_exit/heal_exit/build_pool/save_nodes/commit_library` 均使用严格读取。
  `pool_select` 全程在锁内完成恢复检查、最新库校验、clash_api 切换与读回核对、manual_tag 持久化；PUT/GET 异常或读回不一致时重新读取实际状态并尝试恢复原节点，
  只有 GET 验证恢复才报告 `restored=true`，无法读取时明确 `state=unknown` 而不是伪造 `switched=false`；回滚/持久化失败返回 `partial_failure` 并分别说明运行时与持久化状态。
  测速后的 `heal_exit` 只做切换与 GET 读回验证、不写盘：PUT 前先 GET 确认原节点，PUT 异常后重新 GET（确认目标已生效可判成功、仍在原节点报告失败、读到意外节点或 PUT 后 GET 失败/重试失败时恢复原节点并 GET 验证），无法确认时返回 `partial_failure` / `current=null`、`current_known=false`，不拿 `from` 推断 `current`；
  `meta.manual_tag/auto_exit` 由持锁的 `nodes_test` 在确认切换成功且保存成功后单次统一更新（保存失败保持旧 `manual_tag` 并返回运行时/持久化状态）；
  删除或禁用当前 `manual_tag` 指向的节点时在同一把节点库锁内单次保存并清理 `manual_tag`（记录 `manual_tag_cleared` 原因）；`build_pool`/`commit_library` 会清理失效手动选择；`nodes_state` 只在节点存在且启用时才报告 manual 模式，页面区分节点库状态与仍运行的旧节点；
  `nodes_patch` 对 patch/tag/enabled/remark/note 做严格类型与长度校验，非法输入在加锁/写盘前拒绝。
- **面板单实例**：`server.py` 在导入阶段只读配置/状态（`Core(defer_startup=True)`），启动时先拿 `runtime/.panel.lock`
  并成功 bind 后才执行配置迁移/孤儿自愈/TUN 恢复；端口被占或第二实例启动失败不会调用 `shutdown`、不会停掉正在运行的面板/内核/TUN。
- **HTTP 安全边界**：本机模式同时校验真实 socket 对端为回环、`Host` 只能是 localhost/回环 IP 且端口等于实际监听端口；
  POST/PUT 等状态修改还校验 `Origin`（与当前 Host/端口同源）和 `Sec-Fetch-Site`（拒绝跨站），JSON 接口要求
  `Content-Type: application/json`（`text/plain` 等直接 415）；无 Origin 的本地 Python 客户端仍可正常访问。
  `allow_lan=true` 时保留 LAN 访问，但必须同时开启令牌认证并有非空 `auth_token`（保存配置时强校验，空令牌 fail-closed）；
  启动时强制确认令牌已成功持久化且内存/磁盘一致，保存失败会关闭 socket/释放单实例锁并拒绝监听 LAN；
  启动日志只显示认证状态（new/active），不打印完整令牌；查看令牌请在本机 `config.json` 的 `service.auth_token` 读取，
  `/api/config` 等接口响应中的令牌统一脱敏为 `***`；
  `_auth_ok` 对 `allow_lan=true` 独立 fail-closed（`auth_enabled=false` 也拒绝），继续用 `hmac.compare_digest` 比较 Bearer Token；
  修改绑定/端口等监听设置会返回 `restart_required`，需重启面板后生效。
- **长操作有常驻进度条**（测速、更新订阅、重建配置、切换内核…）：显示阶段与已过秒数，期间冲突按钮
  变灰、重复点击被拒绝，结束后自动恢复。没有真实进度就不显示百分比。
- **诊断信息默认折叠**：首屏只有「在不在接管、出口是谁、出口通不通」，注册表值、PID、配置 hash、
  分步明细都在折叠区里。日志页叫「运行日志」，打开时每 3 秒自动刷新，离开即停。

## 快速开始

两种启动方式，按是否需要 TUN 选：

| 启动器 | 权限 | 能做什么 |
|---|---|---|
| `启动面板.cmd`（Win+R `go`） | 启动时请求一次 UAC 提权（管理员令牌） | 全部功能，含 TUN 全局接管 |
| `启动面板-普通权限.cmd` | 不请求 UAC、不提权 | 系统代理 / 浏览器对象仍可正常使用；TUN 必须具有管理员权限，卡片与预检会明确报「未提权」并拒绝启用，不误报其它故障、不假装成功 |

提权版（`启动面板.cmd`）会先自提权再前台跑面板；普通权限版（`启动面板-普通权限.cmd`）直接用当前令牌启动，不会弹 UAC。关窗或 Ctrl+C 即停面板、还原系统代理、停 TUN。

```bat
:: 依赖：Python 3.10+（只用标准库）
python server.py
```

浏览器打开 <http://127.0.0.1:8801/>。

- 用管理员启动器 `启动面板.cmd` 时，每次启动都会请求一次 UAC 提权（Windows 不允许静默提权）；点「否」则面板不启动、系统代理保持原样。
- 用普通权限启动器 `启动面板-普通权限.cmd` 时不会请求 UAC：系统代理、浏览器对象照常可用；只有 TUN 需要管理员令牌，普通权限下面板会明确显示未提权并给出权限提示，不会误报成其它故障。
- 面板只监听回环地址，`allow_lan`默认关闭。
- 内核二进制放`kernels/<id>/`，配置放`kernels/<id>/config.*`；`config.json`里的路径一律相对本目录。
- 仓库只跟踪通用模板 `config.example.json`（无本机路径/浏览器对象/自定义规则，`tun.enabled=false`）；
  实际运行配置 `config.json` 属于本地文件（已加入 `.gitignore`，不入库）。新安装首次启动会由模板初始化本地配置；
  已有 `config.json` 永不自动覆盖，旧配置迁移前先写快照备份。
- 系统代理只写固定端口（`127.0.0.1:17890`），不再写 `AutoConfigURL`；分流一律由 TUN 负责。
- 浏览器对象用 `--proxy-server` + `--proxy-bypass-list`（内置国内域名表）实现同样的分流，不依赖 PAC 服务。
- TUN引擎默认是`kernels\singbox\sing-box.exe`（≥1.12），额外需要同目录的`wintun.dll`；
  引擎的clash_api用`127.0.0.1:9091`（**不占用节点池的9090**）。

## 目录

| 路径 | 作用 |
|---|---|
| `server.py` | HTTP服务（静态资源 + `/api/*` + action白名单） |
| `core.py` | 业务门面（配置、状态、内核、系统代理、更新、浏览器对象） |
| `lib/ports.py` | 端口改写的纯函数（可单测） |
| `rules.py` | 唯一规则源：内置国内域名表、强制代理表、国内网段表 |
| `adapters.py` | 各内核能力表（TCP、SOCKS5、HTTP、SOCKS5 UDP、IPv4、IPv6）+ 兼容性结论 |
| `tun/` | TUN接管层：只读预检、配置生成、Windows只读探针、引擎进程身份与状态机、故障回落 |
| `docs/` | `AUDIT-TUN.md`（架构审计与实测依据）、`TUN.md`（启用步骤与排错） |
| `nodes.py` | 订阅/分享链接 → sing-box配置（节点池，可选）；自动维护保留用户设置 + 跨进程锁 + 暂存提交 |
| `recover.py` | 开机/崩溃后的自恢复（读认证令牌、核对面板身份、健康检查、源码过期扫描；按新版 `tun.enabled=true` 恢复 TUN，旧迁移标记不自动启用） |
| `panel.html` + `static/` | 前端 |
| `tests/` | 纯函数单测 |
| `smoke.py` | 冒烟检查（对外行为） |

## 测试

```bat
python -m unittest discover -s tests -v
python smoke.py
```

配置生成会用仓库里的 sing-box 二进制跑 `check -c` 做官方校验（离线，无副作用）；
二进制、`kernels/*/config.*` 不存在时那组用例会明确跳过（报告里显示 `skipped`），不会假装通过。
smoke.py 在从未启动过内核/面板的干净检出里会把 `runtime/state.json` 标为 `SKIP`，不当作失败。

GitHub Actions（`.github/workflows/ci.yml`）在 `windows-latest` 上覆盖 Python 3.10 与 3.13、Node LTS，
自动跑 unittest（含 Node UI 逻辑测试）、`node tests/ui_objects_test.mjs`、`node tests/ui_coord_test.mjs`、
`node tests/ui_security_test.mjs`，再在 8801 拉起真实面板后执行 `python smoke.py`。
`smoke.py` 只读：本机有 `config.json` 用本机配置，没有时安全读取 `config.example.json` 模板做结构检查，不会覆盖用户配置。

## 安全

- 节点凭据只存在`runtime/pools/nodes.json`与`kernels/*/config.*`，**不入库**。
- 日志只记动作与来源标识，不写URL原文与凭据。
- 面板只绑定回环。TUN是独立接管层：未启用（`tun.enabled=false`）时不建网卡、不改路由、不碰系统代理；
  启用需要管理员权限与`wintun.dll`，预检不过会明确拒绝而不是降级。
- `allow_lan=false` 时 `service.bind` 必须为回环地址；`allow_lan=true` 必须同时启用 `auth_enabled` 与非空 `auth_token`，
  否则保存配置直接拒绝。面板按真实 socket 对端地址判断本机/远端，伪造 `Host: localhost` 无法绕过。
  `tun.interface_name` 只允许字母数字下划线点短横线，并会对 PowerShell 探针参数做单引号转义，防止配置值注入命令。
  `tun.mtu`/`tun.api_port`/出口端口/规则 port 等整数配置拒绝 bool、数字字符串和浮点数，不做 `int(v)` 静默转换；
  `tun.enabled/auto_route/strict_route/dns_hijack/ipv6/exclude_private_networks/fakeip/use_builtin_rules/recover_on_start`
  以及用户规则 `rules[].enabled` 缺失时采用既有默认值，存在时必须是严格 JSON 布尔 true/false，拒绝字符串/数字/null/列表/对象，非法配置在保存前拒绝且不改内存/磁盘/运行状态。
- 端口被占用时只报错，**不杀任何进程**；进程回收先核对映像与创建时间，身份不符绝不 taskkill。
- 节点池自动维护的临时测速内核固定用 `17999` / `127.0.0.1:9099`：启动前查占用，就绪要求监听 PID 与本次进程一致，
  不会把其他服务的 Clash API 误认为临时内核；结束时确认临时进程退出，否则保留诊断目录并记日志。
- 节点池跨进程写互斥锁文件位于 `runtime/pools/.nodes.lock` 与 `.auto.lock`（不提交，运行时生成）；
  自动维护提交时在锁内合并最新正式库，失败不改正式文件。

## 许可

MIT，见`LICENSE`。

## 验收脚本

`tests/accept_cycle.py`会真实启停内核3次、切换内核2次，并在结束时还原系统代理。
运行前确保面板在8801，且你接受这几秒断外网：

```bat
python tests/accept_cycle.py
```
