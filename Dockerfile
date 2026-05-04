# ─── Build Stage ─────────────────────────────────────────────────────────────
FROM node:22-alpine AS builder

WORKDIR /app

# Build deps for native modules (sharp, etc.)
RUN apk add --no-cache python3 make g++

COPY package*.json ./
RUN npm ci

COPY . .

ARG NUXT_APP_BASE_URL=/
ENV NUXT_APP_BASE_URL=$NUXT_APP_BASE_URL

RUN npm run build


# ─── Production Stage ─────────────────────────────────────────────────────────
FROM node:22-alpine AS runner

# dumb-init: proper PID 1 signal handling
# libc6-compat: native module (sharp) musl compatibility
RUN apk add --no-cache dumb-init libc6-compat \
    && addgroup -g 1001 -S nodejs \
    && adduser -S nuxt -u 1001

WORKDIR /app

# Nuxt 3 output is self-contained — only copy .output
COPY --from=builder --chown=nuxt:nodejs /app/.output ./

USER nuxt

ENV NODE_ENV=production \
    NITRO_PORT=3000 \
    NITRO_HOST=0.0.0.0

EXPOSE 3000

ENTRYPOINT ["dumb-init", "--"]
CMD ["node", "server/index.mjs"]
