# Stage 1 (Build)
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
RUN apk add --update --no-cache git make
WORKDIR /app/
COPY go.mod go.sum /app/
RUN go mod download
COPY . /app/
ARG VERSION
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build \
    -ldflags="-s -w -X github.com/mythicalltd/featherproxy/system.Version=$VERSION" \
    -trimpath -o featherproxy featherproxy.go

# Stage 2 (Final). iptables is needed at runtime, so this is not distroless.
FROM alpine:3.20
RUN apk add --no-cache iptables ip6tables ca-certificates
COPY --from=builder /app/featherproxy /usr/bin/
# Run with: --network host --cap-add NET_ADMIN --device /dev/net/tun
#           -v /var/run/docker.sock:/var/run/docker.sock
#           -v /etc/featherproxy:/etc/featherproxy -v /var/lib/featherproxy:/var/lib/featherproxy
CMD [ "/usr/bin/featherproxy", "--config", "/etc/featherproxy/config.yml" ]
