# AGENTS.md — Codex Gemini Collab 项目维护指南

本项目是 **Codex Gemini Collab**（GitHub：`https://github.com/YANGHUIJIE9/codex-gemini-collab`）的独立维护工作区。

## 项目结构
- `plugins/jovii-ai-core/jovii.py`：核心热路径（配置、双槽 Keychain/DPAPI、SQLite WAL 账本与原子审计链、7 步策略门禁、Gemini HTTPS 客户端、MCP stdio Server、CLI）。
- `plugins/jovii-ai-core/extras.py`：按需懒加载模块（SafeVaultFS、受控进化、跨机迁移）。
- `plugins/jovii-ai-core/ui.py`：按需懒加载本机可视化设置中心（`127.0.0.1`）。
- `plugins/jovii-ai-core/skills/jovii-core/SKILL.md`：精简路由与协同 Skill。
- `.agents/plugins/marketplace.json` & `plugins/jovii-ai-core/.codex-plugin/plugin.json`：Codex 插件市场清单与版本号。
- `tests/run_all_tests.py`：全套 9 组离线安全与功能回归测试（零外部请求、\$0 成本）。

## 必须坚守的架构与安全红线
1. **极简 3 文件 · 0 第三方依赖**：严禁引入第三方 pip/npm 包，保持启动热路径零导入 `extras.py` 与 `ui.py`。
2. **费用硬防线**：单机月上限硬顶 `\$8.00`、双电脑每机 `≤\$3.20`；赠额槽（`prepay_grant`）与免费槽（`free_only`）禁止共用同一 Key 或 `project_id`；`PRICING` 内置下限 + 整数微美元向上取整；HTTP `402` 触发跨进程熔断；`allow_grounding` 永久关闭。
3. **测试安全**：绝不读取真实用户 API Key、绝不触碰真实 Obsidian Vault、不产生未授权费用。

## 标准更新与发布流程
1. 修改代码或新增 Gemini 模型（同步更新 `jovii.py` 的 `PRICING`、`__version__` 及 `plugin.json`、`README.md` 版本号）。
2. 运行全套回归测试确认全绿：
   ```bash
   /usr/bin/python3 tests/run_all_tests.py
   ```
3. 推送 GitHub 并同步本机 Codex 插件市场：
   ```bash
   git add . && git commit -m "Release vX.Y.Z: ..." && git push origin main
   git tag vX.Y.Z && git push origin vX.Y.Z
   rm -rf ~/.codex/marketplaces/jovii-local && cp -R . ~/.codex/marketplaces/jovii-local
   codex plugin remove jovii-ai-core@jovii-local ; codex plugin add jovii-ai-core@jovii-local
   ```
