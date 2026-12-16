# BASELINE — proxy 重构前基线

> **2026-12-15 变更**：TUN 预检改为严格只读（残留网卡只报告，清理走 `tun.recover`/`reset_state`）；
> 引擎/内核/浏览器进程回收增加映像+创建时间身份校验与结构化结果；`Core.stop()` 在 TUN 未关/系统代理还原失败/进程未能终止时中止后续步骤且不写 `clean_exit`；
> 节点池自动维护改为暂存测速后统一提交并保留手动节点/禁用/备注/`manual_tag`，增加跨进程节点库锁与单实例锁；
> 服务端来源校验改用真实 socket peer 地址，`allow_lan` 与认证/绑定强校验，PowerShell 探针参数转义；
> 新增 Windows GitHub Actions CI。本文中关于行号、旧预检自动禁网卡、PAC 与恢复流程的描述是当时基线，留作对照。

> **2026-12-14 变更**：PAC 已整体下线（`pac.py` / `pac.template.js` / 8767 服务删除），域名表内嵌到 `rules.py` 并新增国内网段表；本文中关于 PAC、8767 与 `_ensure_pac` 的描述是当时的基线，留作对照。

> 记录时间：2026-11-26 20:10
> 用途：重构时对照，任何一步改完都要能通过 `python smoke.py`。

## 入口与调用关系

```
启动面板.cmd  →  server.py  →  Core (core.py)  →  kernels/*/*.exe
                    ↑
static/app.js（前端）── POST /api/action ──┘
```

| 文件 | 角色 | 行数 |
|---|---|---|
| `server.py` | HTTP 服务：静态资源 + GET/POST/PUT 路由 + action 白名单 | 243 |
| `core.py` | 全部业务逻辑（配置、状态、端口、HKCU、内核、更新、PAC、浏览器对象、探测） | 2653 |
| `nodes.py` | 节点池（订阅/分享链接 → sing-box 配置），当前基本闲置 | 623 |
| `recover.py` | 开机自恢复：PAC → 面板 → 内核 | 163 |
| `proxy_bridge.py` | agent-control 的 go-proxy 桥（只起停 17890） | 121 |
| `panel.html` + `static/*` | 前端（4 个视图 + 节点池页） | 1830 |

## 状态文件（都在 runtime/，不入 git）

| 路径 | 内容 | 谁写 |
|---|---|---|
| `config.json` | 内核预设、模板、源、端口、浏览器对象 | 面板/手工 |
| `runtime/state.json` | 当前内核 pid/预设/端口/系统代理原值 | Core |
| `runtime/active/<id>.<ext>` | 生效配置（从 kernels 复制或从源站落盘） | Core |
| `runtime/run/<stamp>-<id>.*` | 每次启动生成的端口副本 | Core |
| `runtime/pools/*.json` | 节点池与测速结果（含凭据，绝不入库） | nodes.py |
| `runtime/snapshots/` | 落盘快照（只留最近 10 个） | Core.commit |

## 外部副作用清单（重构时一处都不能丢）

1. **注册表**：`HKCU\...\Internet Settings` 的 `ProxyEnable` / `ProxyServer` / `AutoConfigURL`，
   由 `system_proxy_set()` 写、`restore_proxy()` 还原；`system_proxy_modified` 是唯一幂等标志。
2. **进程**：`start()` 起内核、`stop()` 杀内核与浏览器对象；端口被占只报错不杀。
3. **端口**：17890（统一出口）、8767（PAC，由 browser-agent 提供）、8801（面板）。
4. **文件**：生成 `runtime/run/*`、写 `runtime/state.json`、追加 `panel.log` / `kernel.log`。
5. **翻译层**：`_rewrite_json_ports` 会删掉多余入站（Windows 保留端口段会 bind 失败）。

## 已知脆弱点（重构时逐条确认）

- `proxy_original` 缺 `autoconfig` 默认值 → restore 时可能 `DeleteValue` 而非还原。
- `atexit` 与 `finally` 双跑 `shutdown`（多写一份快照）。
- `save_config` 每次落盘都复制快照，只有 `commit` 会裁剪。
- `_mark_source` 直写 `config.json`，无备份。
- `start` 反复 `open(KERNEL_LOG,"ab")` 泄漏句柄。
- `panel.log` / `kernel.log` 不轮转（kernel.log 已 17 MB+）。
- `runtime/staging/` 与 `runtime/run/` 残留不复用不清理。
- **与 browser-agent 的耦合**：`AGENT_DIR`、`PAC_SERVE` 直接调 `debug_browser.py serve-pac`；
  `recover.py` 也依赖它。拆分时先把 PAC 搬进本仓库。

## 冒烟

```
python smoke.py
```
17 项：编译、config 结构、state 与进程一致性、PAC 内容、面板 API、17890（内核启动时才检查）。
改写前后都必须 0 FAIL。
