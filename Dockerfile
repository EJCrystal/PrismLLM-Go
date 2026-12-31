FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.26-alpine AS backend
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY internal/ internal/
COPY cmd/ cmd/
RUN CGO_ENABLED=0 go build -trimpath -o /out/prismllm ./cmd/prismllm

FROM alpine:3.23
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 gateway \
    && mkdir -p /app/data && chown gateway:gateway /app/data
WORKDIR /app
COPY --from=backend /out/prismllm ./prismllm
COPY --from=web /src/web/dist ./web/dist
USER gateway
EXPOSE 8080
ENTRYPOINT ["./prismllm"]
