FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/qwnzkkldsfai/mcpguard-core"
LABEL org.opencontainers.image.description="Zero-dependency MCP security scanner, SARIF 2.1.0 auditor, mcp.lock.json rug-pull detector & offline red-team harness"
LABEL org.opencontainers.image.licenses="MIT"
LABEL io.modelcontextprotocol.server.name="io.github.qwnzkkldsfai/mcpguard-core"

WORKDIR /app
COPY pyproject.toml _pep517.py LICENSE README.md README.zh-CN.md ./
COPY eval ./eval
COPY src ./src

RUN pip install --no-cache-dir .

ENTRYPOINT ["mcpguard", "mcp-stdio"]
