# proxy（Windows 本地代理管理器）

Windows上用的本地代理管理器：一个面板管多个代理内核（clash-meta、sing-box、xray、hysteria、naive、juicity、mieru…），
统一出口端口、统一系统代理、统一PAC分流，外加一个**独立于出口内核的TUN全局接管层**。
纯Python标准库，无第三方依赖（TUN引擎用仓库里已有的sing-box二进制）。

## 它解决什么问题

- **多内核切换**：11个预设，换内核不用改浏览器、不用改系统代理。
- **统一端口**：所有内核都监听`127.0.0.1:17890`，客户端只认这一个端口。
- **PAC分流**：国内域名直连、其余走统一端口；系统代理写成`AutoConfigURL`，不劫持全局。
- **两阶段拉配置**：从源站拉模板 → 预览 → 确认落盘（写入前自动备份 + 快照）。
- **系统代理可还原**：改之前记住原值，停止时逐字段还原；有幂等标志，不会漏还原。
- **开机自恢复**：`recover.py`依次拉起PAC、面板、内核，再做出网自检（可选，需自己建快捷方式/计划任务）。
- **TUN全局接管（可选）**：独立sing-box实例把系统流量抓进虚拟网卡，按统一规则分DIRECT、PROXY、BLOCK；
  IPv4与IPv6一起接管；换出口内核不重建网卡。**只要内核能开一个socks5或http本地入站就能当TUN出口**，
  端口由程序内部决定的内核（psiphon）会在启动后自动识别其端口。需要管理员权限与`wintun.dll`，
  未启用时行为与旧版完全一致。详见 [`docs/TUN.md`](docs/TUN.md)。

## 快速开始

双击`启动面板.cmd`，或Win+R输入`go`回车（`C:\可执行\go.lnk`指向同一个脚本）。
脚本会先用UAC自我提权，再前台跑面板；关窗或Ctrl+C即停面板、还原系统代理、停TUN。

```bat
:: 依赖：Python 3.10+（只用标准库）
python server.py
```

浏览器打开 <http://127.0.0.1:8801/>。

- 提权是**每次启动都请求**的：TUN建网卡必须有管理员令牌，普通权限下的面板只能跑系统代理与PAC。
- Windows不允许静默提权，所以会弹一次UAC确认框；点「否」则面板不启动、系统代理与PAC保持原样。
- 面板只监听回环地址，`allow_lan`默认关闭。
- 内核二进制放`kernels/<id>/`，配置放`kernels/<id>/config.*`；`config.json`里的路径一律相对本目录。
- PAC服务由`pac.py`提供（`127.0.0.1:8767`），内容固定指向统一端口。
- TUN引擎默认是`kernels\singbox\sing-box.exe`（≥1.12），额外需要同目录的`wintun.dll`；
  引擎的clash_api用`127.0.0.1:9091`（**不占用节点池的9090**）。

## 目录

| 路径 | 作用 |
|---|---|
| `server.py` | HTTP服务（静态资源 + `/api/*` + action白名单） |
| `core.py` | 业务门面（配置、状态、内核、系统代理、更新、浏览器对象） |
| `lib/ports.py` | 端口改写的纯函数（可单测） |
| `pac.py` + `pac.template.js` | 分流PAC服务与域名表（TUN的内置规则也从这里拆） |
| `rules.py` | 统一规则模型：PAC与TUN共用一份域名表，带优先级与匹配器 |
| `adapters.py` | 各内核能力表（TCP、SOCKS5、HTTP、SOCKS5 UDP、IPv4、IPv6）+ 兼容性结论 |
| `tun/` | TUN接管层：配置生成、Windows只读探针、引擎进程与状态机、故障回落 |
| `docs/` | `AUDIT-TUN.md`（架构审计与实测依据）、`TUN.md`（启用步骤与排错） |
| `nodes.py` | 订阅/分享链接 → sing-box配置（节点池，可选） |
| `recover.py` | 开机/崩溃后的自恢复 |
| `panel.html` + `static/` | 前端 |
| `tests/` | 纯函数单测 |
| `smoke.py` | 冒烟检查（对外行为） |

## 测试

```bat
python -m unittest discover -s tests -v
python smoke.py
```

配置生成会用仓库里的sing-box二进制跑`check -c`做官方校验（离线，无副作用）；
二进制不存在时那组用例自动跳过，不会假装通过。

## 安全

- 节点凭据只存在`runtime/pools/nodes.json`与`kernels/*/config.*`，**不入库**。
- 日志只记动作与来源标识，不写URL原文与凭据。
- 面板只绑定回环。TUN是独立接管层：未启用（`tun.enabled=false`）时不建网卡、不改路由、不碰系统代理；
  启用需要管理员权限与`wintun.dll`，预检不过会明确拒绝而不是降级。
- 端口被占用时只报错，**不杀任何进程**。

## 许可

MIT，见`LICENSE`。

## 验收脚本

`tests/accept_cycle.py`会真实启停内核3次、切换内核2次，并在结束时还原系统代理。
运行前确保面板在8801，且你接受这几秒断外网：

```bat
python tests/accept_cycle.py
```
