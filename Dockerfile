FROM node:22-bookworm-slim

WORKDIR /app

RUN apt-get update \
  && apt-get install -y --no-install-recommends curl python3 python3-pip \
  && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json* ./
RUN npm ci

COPY . .
ENV NODE_ENV=production
RUN npm run build \
  && printf '#!/bin/sh\ncd /app && exec npx tsx /app/src/cli/cck.ts "$@"\n' > /usr/local/bin/cck \
  && chmod +x /usr/local/bin/cck

ENV PORT=3000

EXPOSE 3000

CMD ["npx", "tsx", "server.ts"]
