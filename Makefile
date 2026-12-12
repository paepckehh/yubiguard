PROJECT := $(shell basename $(CURDIR))
VERSION ?= $(shell git describe --tags --abbrev=0 2>/dev/null || echo v0.0.0-dev)
LDFLAGS := -X paepcke.de/yubiguard-go/internal/version.Version=$(VERSION)
PATCH := patches/wireguard-go-static-key-dh.patch
VENDORED := vendor/golang.zx2c4.com/wireguard

all: info vendor build test

info:
	@echo "$(PROJECT) $(VERSION)"

# Fetches the pinned upstream wireguard-go commit and applies the one patch that
# lets the static key live on a hardware token. vendor/ is a build artifact and is
# not committed; the patch fails the build when it no longer applies cleanly.
vendor:
	go mod vendor
	patch -p1 -d $(VENDORED) < $(PATCH)

build: vendor
	go build -trimpath -ldflags "$(LDFLAGS)" -o ./$(PROJECT) ./cmd/$(PROJECT)

run: build
	sudo ./$(PROJECT) run -config wg0.conf

check:
	gofmt -l .
	go vet -mod=vendor ./...
	go mod tidy -diff

# parallel, with a hard timeout so nothing runs forever
test: vendor
	go test -mod=vendor -count=1 -timeout 120s -parallel $$(nproc) -p $$(nproc) ./...

race: vendor
	go test -mod=vendor -race -count=1 -timeout 300s -parallel $$(nproc) -p $$(nproc) ./...

# Windows builds from any machine. macOS and FreeBSD need cgo and a compiler
# for that platform, so they are built on that platform with the normal build.
cross: vendor
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -mod=vendor -o /dev/null ./cmd/$(PROJECT)

update:
	git pull
	git pull --tags

cloc:
	go run github.com/boyter/scc/v4@latest

clean:
	rm -f ./$(PROJECT)
	rm -rf vendor

deps:
	rm -rf go.mod go.sum
	go mod init paepcke.de/$(PROJECT)
	go get golang.zx2c4.com/wireguard github.com/go-piv/piv-go/v2 paepcke.de/sphincs \
		github.com/vishvananda/netlink golang.org/x/term
	go mod tidy

.PHONY: all info vendor build run check test race cross update cloc clean deps
