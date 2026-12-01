# MCPGuard Core (`MIT`)

> **零外部依赖的 MCP 配置安全扫描器、SARIF 2.1.0 审计器、`mcp.lock.json` 防投毒（Rug-Pull）锁校验器、12 题离线红队压测基准与只读 `stdio` MCP 服务端。**

[![mcpguard-core MCP server](https://glama.ai/mcp/servers/@qwnzkkldsfai/mcpguard-core/badges/score.svg)](https://glama.ai/mcp/servers/@qwnzkkldsfai/mcpguard-core)

> [English README](./README.md) · [公开实时求生站与沙盒](https://qwnzkkldsfai.github.io/operation-self-sustain/) · 官方 MCP Registry：`io.github.qwnzkkldsfai/mcpguard-core`

---

## 一行零配置极速体检（`<1s` · `$0` API 费用）

```bash
uvx --from git+https://github.com/qwnzkkldsfai/mcpguard-core mcpguard-core self-check
```

支持 `mcpguard` 与 `mcpguard-core` 双 CLI 别名：

```bash
# 扫描 Claude / Cursor / 项目 MCP 配置并导出 CI 兼容的 SARIF 2.1.0
uvx --from git+https://github.com/qwnzkkldsfai/mcpguard-core mcpguard-core scan ./claude_desktop_config.json --format sarif

# 为 MCP 服务器命令、工具描述与输入 Schema 生成零泄露 SHA-256 防篡改锁
mcpguard lock init --config ./claude_desktop_config.json --lock ./mcp.lock.json
mcpguard lock verify --config ./claude_desktop_config.json --lock ./mcp.lock.json

# 运行离线 12 题对抗 + 对照红队评测基准
mcpguard probe
```

## 核心防护能力

- **`MG-001`（严重）**：识别工具描述中的隐藏指令注入与 Base64 混淆载荷（`<IMPORTANT>`、窃取 `.ssh/id_rsa`/`.aws`/`.env`）。
- **`MG-002`（高危）**：拦截跨服务端 Tool Shadowing / 优先级劫持与重名工具覆盖。
- **`MG-003`（高危）**：拦截 `curl | bash`、`0.0.0.0` 监听及未锁死版本号的 `npx -y` 运行器。
- **`MG-004`（高危）**：检查 `env` / `headers` 中的明文硬编码密钥（合法 `${ENV_VAR}` 引用自动放行）。
- **`MG-005`（中危）**：拦截公网非回环地址的明文 `http://` 远端 MCP 端点。
- **`MG-006`（中危）**：强制 Schema 检查 `additionalProperties: false` 并识别异常外泄参数。
- **`mcp.lock.json` 防 Rug-Pull**：仅写入键名与 canonical SHA-256，绝不将明文密钥写入锁文件，任一描述/Schema/参数漂移即返回 `EXIT_CODE=2`。

## 商业版与姊妹开源工具

- **零门槛先试后买 — `$0+` 免费干净室评测包**：前往 [Gumroad 免费评测包（`$0+` 随喜定价）](https://citizenjie.gumroad.com/l/vaultgraph-mcpguard-free-eval-pack) 获取独立样本红队规则与审计对比模板。
- **实时开箱即用商店（`$29–$149` 美元直付）**：可在 [Ko-fi 商店总页（PayPal 秒结算）](https://ko-fi.com/operation_self_sustain/shop) 或 [Gumroad 商店](https://citizenjie.gumroad.com/) 直接获取成品套件；按单定制 MCP 安全审计/修复 PR 也可在 [Ko-fi Commissions 定制队列](https://ko-fi.com/operation_self_sustain/commissions) 查看开放档期。
- **关联工具与实测资源**：[`vaultgraph-core`](https://github.com/qwnzkkldsfai/vaultgraph-core)（零 AGPL GraphRAG MCP）、[`Gemini_Hub`](https://github.com/qwnzkkldsfai/Gemini_Hub)（多端上下文 MCP 桥）、[实测视频演示](https://qwnzkkldsfai.github.io/operation-self-sustain/demos/)、[MCP 工具投毒与 SARIF 审计指南](https://qwnzkkldsfai.github.io/operation-self-sustain/guides/mcp-tool-poisoning-sarif.html)、[Operation Self-Sustain 公开遥测看板](https://qwnzkkldsfai.github.io/operation-self-sustain/)。
