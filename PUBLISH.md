# 发布准备清单（未发布）

> 目标：能在 GitHub 上公开，且不含个人信息、凭据、机器路径。
> 现在**还没有发布**，只是把该做的检查列清楚。

## 一、必须做（不做就别公开）

- [ ] **选许可证**：MIT / Apache-2.0 / GPL-3.0 三选一，加 `LICENSE` 文件，README 的「许可」一节改掉。
- [ ] **确认凭据零泄漏**：`git log -p | rg -i "auth_str|password|uuid|vmess://|vless://|trojan://|ss://"` 必须无命中（历史里也不能有）。
- [ ] **确认无个人路径**：`git grep -n "C:\\\\Users"` 必须无命中。
- [ ] **确认无个人资料**：`.local/` 已 gitignore；`COMMISSIONER-STATE.md`、`notes/`、`.workbuddy/` 已移出。
- [ ] **config.json 脱敏**：`sources` 里的源站 URL 是公开镜像，可保留；`kernels[].exe` 是相对路径，可保留；
      但 `proxy.browsers[].path` 是 `C:\\Program Files\\...`，属于通用路径，可保留。
- [ ] **README 截图**：面板 4 个视图各一张，去掉本机路径与节点名。

## 二、建议做

- [ ] 把 `core.py` 再拆一层（`kernel` / `update` / `browserobj` / `probe`），现在 2500 行仍是单类。
- [ ] `state.json` 从「校验 + 自愈」升级成显式状态机（idle / running / degraded）。
- [x] 给 `Core` 的关键路径补集成测试：起停假内核、换预设、还原系统代理（可用注册表 mock）；进程身份/停止事务回归已覆盖。
- [x] **GitHub Actions CI**：已新增 `.github/workflows/ci.yml`（`windows-latest`，Python 3.10/3.13，Node LTS）：
      unittest（含 Node UI 测试）、两个 `tests/ui_*_test.mjs`、拉起真实面板后跑 `python smoke.py`。
      无 `kernels/`/`sing-box` 时相关用例显示 `skipped`，smoke 把不存在的 `runtime/state.json` 标为 `SKIP`，不假装通过。
- [ ] `CHANGELOG.md` 从 `git log` 整理。
- [ ] 提供 `config.example.json`，把真实 `config.json` 改成 gitignore。

## 三、发布前最后一步

```bat
git remote add origin <你的仓库地址>
git push -u origin master
```

推之前再跑一次：

```bat
python -m unittest discover -s tests -v
python smoke.py
```
