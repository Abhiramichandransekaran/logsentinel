# LogSentinel: frontend + API + agent in one small image.
#   docker compose up --build   ->  http://localhost:8080

# ---- 1. frontend (02-frontend) ----------------------------------------------
FROM node:22-alpine AS web
WORKDIR /src/02-frontend
COPY 02-frontend/package.json 02-frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY 02-frontend/ ./
RUN npx tsc -b && npx vite build

# ---- 2. Go API (03-backend + 01-cybersecurity + 04-data-systems) -------------
FROM golang:1.27-alpine AS api
WORKDIR /src
COPY 01-cybersecurity/sigauth 01-cybersecurity/sigauth
COPY 04-data-systems/segstore 04-data-systems/segstore
COPY 04-data-systems/mmr 04-data-systems/mmr
COPY 03-backend/logsentinel/go.mod 03-backend/logsentinel/go.sum 03-backend/logsentinel/
WORKDIR /src/03-backend/logsentinel
RUN go mod download
COPY 03-backend/logsentinel/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/agent ./cmd/agent

# ---- 3. runtime ----------------------------------------------------------------
FROM alpine:3.21
RUN adduser -D -u 10001 sentinel && mkdir /data && chown sentinel /data
WORKDIR /app
COPY --from=api /out/ /app/bin/
COPY --from=web /src/02-frontend/dist /app/web
COPY 03-backend/logsentinel/config /app/config
# Sensible defaults so a host only needs DATABASE_URL (and LS_KEYS_JSON in production).
ENV LS_WEB_DIR=/app/web LS_KEYS_FILE=/app/config/keys.dev.json LS_DATA_DIR=/data
USER sentinel
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/app/bin/server"]
