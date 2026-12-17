# TUN接管架构审计（阶段一）

> **2026-12-15 现行实现变更**（保留本审计作为历史记录）：
> - TUN 预检严格只读：`preflight`/`preflight_static` 不再在发现残留网卡时调用 `disable_adapter`，只报告 `adapter_clean` 失败；清理只在 `tun.recover`/`reset_state` 中做。
> - 引擎进程回收 (`_stop_proc`) 先核对「映像路径 + 进程创建时间」（启动时记录 `pid_created`），身份不符/读不到身份绝不 `taskkill`；taskkill 检查返回码并回查，只有确认原进程退出才算终止。
> - `stop()` 与 `reset_state()` 共用同一校验：进程未确认终止不得禁用网卡；检查网卡残留路由并比对启用前后 IPv4/IPv6 默认路由（gateway/interface；metric 仅展示，Windows 自动调整跃点数不算残留；网卡已确认 absent/disabled 且无 TUN 残留路由时，换 Wi-Fi 导致的默认路由变化按外部网络变化处理），探针读不到（`None`）视为未知；全部确认才写 `off/clean_exit=true`，否则保留 PID/现场并 `degraded`。
> - `status()` 不再在 `starting` 状态触发后台复位，后台复位前二次确认进程状态，避免与 `start()` 并发写乱状态。
> - 内核/浏览器进程回收 (`Core._terminate_owned_process`) 返回结构化结果（terminated/already_exited/identity_mismatch/unverified/still_running/failed）；`Core.stop()` 在 TUN 未关、系统代理还原失败、浏览器或内核未能终止时中止后续破坏动作，不提前写 `clean_exit`/不删运行副本。
> - `tun.interface_name` 严格限制字符集，PowerShell 探针参数单引号转义；`default_v4_routes`/`default_routes` 读不到时返回 `None`（未知）而非空表。
>
> **2026-12-14 变更**：本审计记录的是 PAC 下线前的状态；PAC 已于同日删除，域名表内嵌 `rules.py`（`DOMESTIC_SUFFIXES` / `FORCE_PROXY_SUFFIXES`），并新增 `CN_DIRECT_CIDRS` 国内网段直连。其余结论仍然有效。

> 时间：2026-12-14 12:5x～13:0x
> 范围：本仓库（`C:\tools\proxy`，远端`ChangGuanDaoRen/proxy`）当前`main`分支
> 方法：读源码 + 读配置文件 + 跑只读命令与一次真实SOCKS5探测；**没有**启停任何内核、没有改系统代理

## 一、现有架构（改之前）

```
启动面板.cmd → server.py ──HTTP/JSON──> panel.html + static/app.js
                    │
                    └─> Core (core.py, 2689 行单类)
                          ├─ 配置读写：config.json与runtime/snapshots
                          ├─ 生效配置：runtime/active/<内核>.* → runtime/run/<时间戳>-<内核>.*（端口改写副本）
                          ├─ 内核进程：Popen + Job Object + taskkill（只杀自己拉起的 PID）
                          ├─ 系统代理：HKCU Internet Settings（ProxyEnable、ProxyServer、AutoConfigURL）
                          ├─ PAC：pac.py 在 127.0.0.1:8767 出 /proxy.pac（内容来自 pac.template.js）
                          ├─ 代理对象：proxy.objects与active_objects（浏览器实例 + 系统全局 + 仅内核）
                          └─ 节点池：nodes.py 生成 runtime/pools/pool.json（sing-box 配置）
```

关键事实（读数）：

| 事实 | 读数与出处 |
|---|---|
| 统一端口 | `config.json` → `proxy.unified_port = 17890`，所有内核预设`port`都是17890 |
| 当前在跑的内核 | `runtime/state.json`：`kernel_preset=singbox`、`protocol=mixed`、`kernel_pid=7104` |
| 该内核实际入站 | `runtime/run/20261214-101253-singbox.json`：`type=mixed`、`listen=127.0.0.1`、`listen_port=17890` |
| 系统代理当前状态 | `system_proxy_modified=true`（HKCU的`AutoConfigURL`指向本项目PAC） |
| 面板 | 127.0.0.1:8801在听（pid 4092），PAC 127.0.0.1:8767在听（pid 13052） |
| 内核进程 | pid 7104独占17890，`netstat`显示7条ESTABLISHED |

## 二、可复用模块（不重写）

| 模块 | 复用什么 | 为什么必须复用 |
|---|---|---|
| `lib/ports.py` | 端口改写纯函数 | 已经有单测，TUN引擎配置不需要改写端口，但内核侧仍靠它 |
| `core.Core.start/stop` | 内核生命周期、Job Object、PID身份校验 | 再写一套启停就会有两套状态，`state.json`会被互相覆盖 |
| `core._apply_scope` | 系统代理、PAC、浏览器对象作用域 | TUN模式下要**跳过**它，而不是复制一份 |
| `core.save_config` + `_write_json_atomic` + 快照 | 配置事务、备份、原子写 | 新字段必须走同一套事务，否则旧版读到半份文件 |
| `pac.py` + `pac.template.js` + `rules.load_pac_domains()` | 国内域名与强制代理域名清单 | 同一份清单同时喂PAC与TUN，避免两套分流长期分叉 |
| `nodes.py`（build_pool与clash_api） | `runtime/pools/pool.json`与`127.0.0.1:9090`的clash_api | TUN引擎的clash_api必须换端口（9091），否则和节点池撞车 |
| `recover.py` | 开机自恢复顺序（PAC → 面板 → 内核） | TUN不在开机自启范围，恢复判定放在`Core.__init__`里 |
| `smoke.py`与`tests/` | 冒烟与单测脚本 | 新功能必须能挂进现有的验收路径 |

## 三、必须新增的模块

| 新模块 | 职责 | 为什么不能塞进core.py |
|---|---|---|
| `rules.py` | 统一规则模型 + 匹配器 + PAC→规则转换 | 纯函数、可单测；`core.py`已经2689行 |
| `tun/config_builder.py` | 规则 → sing-box 1.13配置 | 配置格式与版本强相关，必须能被`sing-box check`独立验证 |
| `tun/windows.py` | 权限、wintun、网卡、路由、DNS只读探针 | 全是subprocess与本地化文本，集中一处便于替换 |
| `tun/manager.py` | 引擎进程 + 状态机 + 故障回落 | 状态机要能脱离core单测（用假探针、假进程） |
| `adapters.py` | 内核能力表（TCP、SOCKS5、HTTP、UDP、IPv4、IPv6）与兼容性结论 | 能力必须带「依据 + 日期」，和业务逻辑分开审查 |

## 四、现有设计里会冲突的点（已处理）

1. **端口冲突**：节点池（`pool.json`）已经占用`127.0.0.1:9090`作clash_api。TUN引擎的clash_api默认改成`9091`，并在`smoke.py`里加了一条断言防回退。
2. **系统代理 ≠ TUN**：两者同时生效等于两道分流。进入TUN前先`restore_proxy()`（还原用户原值），退出后也不自动重挂PAC —— 否则「关掉TUN却没网」会变得无法解释。
3. **`_apply_scope`会写HKCU**：TUN运行中必须短路。已加`_tun_running()`判断，跳过HKCU与浏览器拉起，只做「回收不该在跑的对象」。
4. **`stop()`会连TUN一起关**：`switch_kernel`、`kernel_apply`、`pool_apply`原本都调用`stop()`，那样换内核就会重建TUN。已改为TUN运行中走`stop_kernel_only()`（只停内核与临时副本），换完再`tun_outlet_sync()`。
5. **`tun_enabled`旧字段**：旧版`save_config`直接拒绝`tun_enabled=true`（「TUN全局本版未实现」）。现在迁移成`tun.enabled`，`tun_enabled`保留为镜像字段，写错（有`tun_enabled`没`tun`段）仍然拒绝。
6. **进程路由循环**：出口内核连远端节点的那条连接如果被再送进TUN，就是「代理→TUN→代理」。已内置`exclude-outlet`规则（按进程名直连）+ `route.auto_detect_interface=true`。
7. **DNS**：本项目从不改系统DNS（只改HKCU的代理键），所以TUN也不改。TUN内用`hijack-dns`劫持53端口并用同一份规则选本地/远端DNS。

## 五、各内核真实兼容性

先说明判定依据的三种档次：`verified`（本机实测）/ `static`（仓库配置或官方文档为依据，本机没跑过）/ `unverified`（没依据）。**没有任何一项凭「协议字段写了socks5」就标成可用。**

| 内核 | 版本读数 | 本地入站 | TCP | HTTP | SOCKS5 UDP | 结论 |
|---|---|---|---|---|---|---|
| sing-box | `sing-box version 1.13.13` `with_gvisor,with_quic,...` | mixed 17890 | 实测 ✅ | 实测 ✅ | 实测 ✅ | 完整兼容 |
| 节点池(pool) | 同sing-box；`pool.json`入站`type=mixed` 17890，clash_api 9090 | mixed 17890 | 有依据 | 有依据 | 同引擎，未单独实测 | 部分兼容 |
| clash-meta | `Mihomo Meta v1.19.27 windows 386 with_gvisor` | `mixed-port`（config.yaml） | 有依据 | 有依据 | 未实测 | 部分兼容 |
| xray | `Xray 26.3.27 windows/386` | socks 1080（`settings.udp=true`）+ http 1081 | 有依据 | 有依据 | 有依据（配置显式开启） | 部分兼容 |
| hysteria v1 | `hysteria version v1.3.5` | socks5 1080（`disable_udp:false`） | 有依据 | 无（v1没有HTTP入站） | 有依据 | 部分兼容 |
| hysteria2 | 版本串未取到 | socks5 1080 | 有依据 | 无 | **未验证** | 部分兼容 |
| naiveproxy | `naive.exe` 2026-06-14构建 | `listen: socks://127.0.0.1:1080` | 有依据 | 未验证 | **明确不支持**（协议只承载TCP） | 部分兼容 |
| juicity | `juicity-client v0.4.0` | `listen 127.0.0.1:1080` | 有依据 | 未验证 | 未验证 | 部分兼容 |
| mieru | 版本串未取到 | `socks5Port 3080` | 有依据 | 无 | 未验证 | 部分兼容 |
| shadowquic | 2026-06-16构建 | `inbound.type=socks` 4080 | 有依据 | 无 | 未验证 | 部分兼容 |
| psiphon | `psiphon3.exe` 2025-06-04构建 | **无外部配置，端口内部决定** | 不支持 | 不支持 | 不支持 | 暂不兼容 |

实测细节（2026-12-14，对运行中的17890，只做握手/本机请求）：

- SOCKS5 greeting `05 00`，CONNECT到`127.0.0.1:8801`返回`05 00 00 01`；
- HTTP绝对URI `GET http://127.0.0.1:8801/api/state`返回`HTTP/1.1 200 OK`（mixed入站同时吃HTTP）；
- UDP ASSOCIATE返回中继`127.0.0.1:<随机端口>`，经中继向`8.8.8.8:53`发DNS查询，收到 **93字节**应答（`00000001 08080808 0035 abcd…`）。

## 六、引擎（sing-box）侧的关键实测结论

1. **1.13移除了legacy inbound字段**：带`inbound.sniff=true`的配置被`check`直接判死
   （`legacy inbound fields are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0`）。
   嗅探必须写成route规则`{"action":"sniff"}`，DNS劫持写成`{"protocol":"dns","action":"hijack-dns"}`。
2. **geoip与geosite已移除**：带`geoip:cn`的配置在1.8起废弃、1.12起移除，`check`报
   `geoip database is deprecated ... removed in sing-box 1.12.0`；仓库里的`geosite.db`（2022年的老格式）
   喂给1.13报`invalid sing-box rule-set file`。**因此本项目不用geo规则**，分流靠PAC域名表 + 显式IP/端口/进程规则。
3. **`check`不校验`tun.stack`这类枚举**：故意写`"stack":"nonsense"`仍然`exit=0`。
   所以stack/udp/api_port这些值由本项目自己的`config_builder.validate()`把关。
4. **没有wintun.dll**：`kernels/singbox/`、`C:\Windows\System32\`、`PATH`里都没有。
   二进制里只有对`wintun.dll`的字符串引用（动态加载），不带内嵌副本 → **本机现在建不出TUN网卡**。
5. **当前不是管理员**：`IsUserAnAdmin()`返回False。TUN建网卡必须要管理员令牌。
6. `experimental.clash_api`可以给出selector的热切换能力（本机这份sing-box预设配置里没开，
   TUN引擎配置里默认开`127.0.0.1:9091`）。

## 七、建议实施顺序（与最终实现一致）

1. 规则模型（`rules.py`）+ 从PAC解析域名表 → 保证PAC与TUN同源；
2. 配置生成（`tun/config_builder.py`）+ 用真`sing-box check`逐份验证；
3. 只读探针（`tun/windows.py`）→ 权限、wintun、网卡、路由、DNS；
4. 状态机与回落（`tun/manager.py`）+ 假探针单测；
5. 内核能力表（`adapters.py`）→ 谁可以当TUN出口、UDP到底有没有；
6. core接线（配置迁移、`stop_kernel_only`、`tun_outlet_sync`、`state()`第6步）；
7. 面板展示与动作 + 冒烟/单测 + 文档。

## 八、已知无法在本机验证的项（必须人工在管理员会话里做）

- TUN网卡真正建立、默认路由被`/1`路由覆盖、以及关闭后路由回落；
- 进程匹配（`process_name`）在Windows上是否真能命中（需管理员，sing-box文档未承诺全场景）；
- clash_api的`PUT /proxies/outlet`能否在不重建网卡的情况下切换出口；
- 出口内核崩溃后TUN侧的检测与恢复时长。

这些在`docs/TUN.md`里都给了操作步骤与判定标准，**当前代码不会把它们标成已验证**。

## 九、环境缺口（启用前必须补齐）

| 缺口 | 读数 | 补法 |
|---|---|---|
| 管理员令牌 | `is_admin=False` | 启动器`启动面板.cmd`已改为自提权（2026-12-14）：Win+R`go`或双击即弹一次UAC，点「是」后同一条进程完成启动，不再需要手工右键「以管理员身份运行」 |
| wintun.dll | 三个位置都找不到 | 从 <https://www.wintun.net/> 取与`sing-box.exe`同架构（本机是 **386**）的`wintun.dll`，放到`kernels\singbox\` |
