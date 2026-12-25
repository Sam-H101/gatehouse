# The TypeScript client of scripts/clients-check.sh. The build context is this folder.
FROM node:26.15.1-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e
WORKDIR /client
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund --no-update-notifier
COPY client.mjs ./
USER 1000:1000
CMD ["node", "client.mjs"]
