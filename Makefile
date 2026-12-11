GIT_HEAD = $(shell git rev-parse HEAD 2>/dev/null | head -c8)
LDFLAGS = -s -w -X github.com/mythicalltd/featherproxy/system.Version=$(GIT_HEAD)

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o build/featherproxy_linux_amd64 featherproxy.go
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o build/featherproxy_linux_arm64 featherproxy.go

test:
	go test -race ./...

# Three nodes in Docker-in-Docker; needs a local Docker daemon that can run
# privileged containers.
e2e:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o build/featherproxy featherproxy.go
	./test/e2e/run.sh build/featherproxy

clean:
	rm -rf build/

.PHONY: build test e2e clean
