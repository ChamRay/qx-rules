# qx-rules

Quantumult X 自建规则与运维脚本仓库。

**设计原则**：订阅链接留在本地配置，本仓库只存规则和脚本，可安全公开。改完规则 push 后，QX 按 `update-interval` 自动拉取，无需重新导入配置。

---

## 目录结构

```
qx-rules/
├── rules/
│   ├── custom-direct.list   # 国内直连修正（B站评论、误转向站点、私网段）
│   ├── custom-ai.list       # GPT / Claude / Antigravity 美国 AI 专线
│   └── custom-proxy.list    # 境外加速站点、Google 宽泛域名、广告拦截
└── scripts/
    ├── ai_line_check.py     # 美国 AI 节点逐个体检（出口 IP + Google 探针）
    ├── apply_whitelist.py   # 把合格节点写成 美国AI专线 白名单
    ├── auto_whitelist.py    # 自动体检 + 自动摘除 + 同步 iPhone
    ├── cdn_speed_test.py    # CDN 分片真实下载测速
    ├── node_audit.py        # 节点筛选（干净 + 快速）
    └── sub-health.js        # 订阅健康检查（QX task_local 脚本）
```

---

## QX 订阅配置

在配置的 `[filter_remote]` 段加入以下三行（**顺序不能变**，策略组必须已在本地 `[policy]` 定义）：

```ini
# ===== 自建规则（本仓库，最高优先级）=====
https://raw.githubusercontent.com/ChamRay/qx-rules/main/rules/custom-direct.list, tag=自建直连, force-policy=direct, update-interval=86400, opt-parser=false, enabled=true
https://raw.githubusercontent.com/ChamRay/qx-rules/main/rules/custom-ai.list, tag=自建AI, force-policy=美国AI专线, update-interval=86400, opt-parser=false, enabled=true
https://raw.githubusercontent.com/ChamRay/qx-rules/main/rules/custom-proxy.list, tag=自建代理, update-interval=86400, opt-parser=false, enabled=true
```

**关键说明**：

1. **顺序**：三条订阅放在 `[filter_remote]` 最前面（在 ChinaMax 及所有第三方规则集之前），确保自建修正优先匹配。顺序为 `custom-direct` → `custom-ai` → `custom-proxy`。本地 `filter_local` 里的同名规则保留作兜底（GitHub 不可用时仍生效），不冲突。
2. **force-policy 用法**：
   - `custom-direct.list` 用 `force-policy=direct` 强制全部直连——因为它专门修正第三方规则集的错误转向。
   - `custom-ai.list` 用 `force-policy=美国AI专线` 强制全部走 AI 专线。
   - `custom-proxy.list` **不加 force-policy**，保留文件内每条规则自己的策略（网速超快 / 视频加速 / 日本延迟优选 / reject）。
3. **opt-parser=false**：这些是 QX 原生格式，不需要 Clash/Surge 转换。
4. **update-interval=86400**：每天自动更新一次。想更快可改 3600（1 小时）。

---

## 更新流程

```bash
cd qx-rules
# 修改 rules/*.list 或 scripts/*
git add .
git commit -m "更新规则：xxx"
git push
```

QX 会在下次刷新时自动拉取。想立即生效：Quantumult X → 配置 → 下拉刷新 / 隧道重启。

**注意**：QX 对 `filter_remote` 的更新有缓存。如果 push 后没生效，去 QX 的「资源包」页面手动下拉刷新对应规则集。

---

## 脚本用途

脚本是本地运维工具（在 Mac 上运行），不是 QX 内执行的 JS：

| 脚本 | 用途 |
|------|------|
| `node_audit.py` | 从订阅缓存解析节点，逐个测 gstatic / ChatGPT 地区 / Claude API，筛出干净快速节点 |
| `ai_line_check.py` | 测节点出口 IP + Google 官方 `fetchConfig` 探针（401 为合格） |
| `apply_whitelist.py` | 把体检结果写成 `美国AI专线` 的 `server-tag-regex` 白名单 |
| `auto_whitelist.py` | 定时体检 + 滞回 + 黑名单 + 自动摘除 + 写回配置 + 同步 iPhone |
| `cdn_speed_test.py` | 对指定视频 CDN 分片做真实下载测速，找最快节点 |
| `sub-health.js` | QX `task_local` 脚本，检查订阅存活和余量（需在 QX 内配置） |

运行示例：

```bash
python3 scripts/node_audit.py
python3 scripts/auto_whitelist.py --dry-run
```

依赖：`bin/mihomo`（v1.19.34）需放在脚本同级目录的 `../bin/` 下，脚本会自动查找。

---

## 与本地配置的关系

本仓库**不包含**以下内容（它们在本地 `default.conf`）：

- 机场订阅链接（`[server_remote]`）
- 策略组定义（`[policy]`）
- MITM 配置
- 完整的 `filter_local`（本仓库只存其中人工维护的部分）

所以导入本仓库规则前，请确保本地配置里已定义这些策略组：

```
网速超快、美国AI专线、视频加速、日本延迟优选、美国延迟优选、
香港延迟优选、台湾延迟优选、韩国延迟优选、新加坡延迟优选、延迟优选节点、
网易云解锁、苹果服务、reject、direct
```
