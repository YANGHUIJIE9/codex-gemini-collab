# Codex Gemini Collab（Codex + Gemini 双模型协同插件 · v4.1.4）

**让 Codex 一键协同调用 Gemini 的极简 MCP 插件 —— 仅 3 个 Python 文件 · 零第三方依赖 · 跨平台（macOS / Windows）· 内置 \$8/\$3.20 防超支硬上限。**

## 核心特点
- **超轻量 0 依赖**：仅 3 个 Python 文件（`jovii.py` 热路径 + 按需懒加载 `extras.py` 与 `ui.py`）+ 1 个精简 Skill（`SKILL.md`），全包仅 **44 KB**，Python 3.9+ 开箱即用。
- **低 Token 消耗**：默认仅暴露 2 个 MCP 工具（`core_status`、`gemini_invoke`），按任务档位自动封顶输出 Token（L1 `1024` / L2 `2048` / L3 `3072` / L4 `4096`），简单问题（L0）强制留在本地零外呼。
- **零超支费用护栏**：支持 **Google AI Pro \$10/月赠额优先**（本机不可绕过硬上限 **\$8.00/月**，双电脑模式每台 **≤\$3.20/月**）与 **免费无卡 Free Tier** 严格分槽，API Key 直存系统钥匙串（macOS Keychain / Windows DPAPI），HTTP `402` 自动跨进程熔断，API Google Search Grounding 永久硬关。
- **可视化一键设置中心**：随时运行 `jovii.py ui` 在本机浏览器（`127.0.0.1`）灵活配置费用模式、API Key、四档路由预设（智能均衡 / 深度质量 / 极速 / 极省）、模型槽位与外传模式，用完即关、零后台常驻。

---

## 快速安装（macOS & Windows 通用）

> 前置要求：已安装 Codex CLI / Codex Desktop 与 Python 3.9+（macOS 自带 `/usr/bin/python3`；Windows 需安装 Python 3.9+ 并确保 `python3` 或 `python` 在 `PATH` 中）。

### 1. 从 GitHub 添加插件市场并安装
```bash
codex plugin marketplace add YANGHUIJIE9/codex-gemini-collab
codex plugin add jovii-ai-core@jovii-local
```

### 2. 打开本机可视化设置中心并填入你的 Gemini API Key
- **macOS**：
  ```bash
  python3 ~/.codex/plugins/cache/jovii-local/jovii-ai-core/4.1.4/jovii.py ui
  ```
- **Windows (PowerShell)**：
  ```powershell
  python "$env:USERPROFILE\.codex\plugins\cache\jovii-local\jovii-ai-core\4.1.4\jovii.py" ui
  ```
在打开的本地网页中：
1. 选择计费模式（赠额优先 / 免费层 / 暂停）与单机或双电脑模式；
2. 填入你的 Google AI Studio Project ID 与 API Key，点 **「存入 Key」**；
3. 点 **「测试当前槽连通」** 确认成功，再点 **「保存设置」** → **「安全关闭」**。

### 3. 在 Codex / Work 模式里使用
新开一个 Codex / Work 对话，发送：
- 查状态与额度：`调用 core_status 检查 Codex Gemini Collab 状态`
- 双模型协同：`用 Codex Gemini Collab 调 Gemini 帮我交叉评审/起草……`

---

## 持续更新与卸载

```bash
# 一键拉取 GitHub 最新版本
codex plugin marketplace upgrade jovii-local

# 随时彻底卸载（绝不触碰你的本地文档或笔记）
codex plugin remove jovii-ai-core@jovii-local
```

## 安全与隐私说明
- 本仓库仅包含干净源码与清单，不含任何个人 API Key 或用户数据。
- API Key 仅存储在用户本机的 macOS Keychain 或 Windows DPAPI 中，永不写入配置文件或同步到云端。
- 默认开启 `frozen_only` 严格白名单外传与密钥正则防泄露扫描；若仅处理非机密公开内容，可在设置中心手动切换为 **「非机密顺滑模式」**（仍 100% 强制执行 \$8/\$3.20 硬上限与密钥防泄露拦截）。
