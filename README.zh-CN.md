# MCPGuard Core (`MIT`)

> **零外部依赖的 MCP 配置安全扫描器、SARIF 2.1.0 审计器、`mcp.lock.json` 防投毒（Rug-Pull）锁校验器、12 题离线红队压测基准与只读 `stdio` MCP 服务端。**  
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

- **商业增强路线 — MCPGuard 气隙安全审计与红队压测一体机（Stage-2 筹备中 · 早鸟 `$99` / 标准 `$149`）**：包含 250+ RTX 4090 / Colab 校准对抗语料库、运行时 `stdio` 锁代理及 EU AI Act Art. 15 / SOC 2 审计证据包。
- **关联工具**：[`vaultgraph-core`](https://github.com/qwnzkkldsfai/vaultgraph-core)（零 AGPL GraphRAG MCP）、[`Gemini_Hub`](https://github.com/qwnzkkldsfai/Gemini_Hub)（多端上下文 MCP 桥）、[Operation Self-Sustain 公开遥测看板](https://qwnzkkldsfai.github.io/operation-self-sustain/)。
