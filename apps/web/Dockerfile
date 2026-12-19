# NetScope dashboard container (Next.js standalone output).
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-fund --no-audit

FROM node:22-alpine AS build
WORKDIR /app
ARG NEXT_PUBLIC_NETSCOPE_API_URL=http://127.0.0.1:8000
ENV NEXT_PUBLIC_NETSCOPE_API_URL=$NEXT_PUBLIC_NETSCOPE_API_URL \
    NEXT_TELEMETRY_DISABLED=1 \
    NETSCOPE_STANDALONE=1
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

FROM node:22-alpine AS run
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0 PORT=3000
COPY --from=build --chown=node:node /app/.next/standalone ./
COPY --from=build --chown=node:node /app/.next/static ./.next/static
USER node
EXPOSE 3000
CMD ["node", "server.js"]
