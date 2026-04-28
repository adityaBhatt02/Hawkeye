FROM golang:1.22-alpine AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o hawkeye ./main.go

FROM alpine:3.19

# Install trivy
RUN apk add --no-cache curl \
    && curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin \
    && apk del curl

WORKDIR /app
COPY --from=builder /app/hawkeye .
COPY --from=builder /app/db/schema.sql ./db/schema.sql

EXPOSE 9233
CMD ["./hawkeye"]
