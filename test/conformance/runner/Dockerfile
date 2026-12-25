# The official MCP conformance suite in the version that the lock file names. Test use only.
FROM node:lts-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214
WORKDIR /suite
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY authorization.sh ./
USER 1000:1000
ENTRYPOINT ["node", "node_modules/@modelcontextprotocol/conformance/dist/index.js"]
