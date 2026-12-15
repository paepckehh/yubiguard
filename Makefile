PROJECT := yubiguard
# Without a tag the build keeps the release tag in internal/version.
VERSION ?= $(shell git describe --tags --abbrev=0 2>/dev/null)
LDFLAGS := $(if $(VERSION),-X paepcke.de/yubiguard/internal/version.Version=$(VERSION))

all: info build test

info:
	@echo "$(PROJECT) $(VERSION)"

# third_party/wireguard is the pinned upstream commit plus the one patch that lets
# the static key live on a hardware token. scripts/upstream.sh rebuilds it. It is
# committed, so `go run paepcke.de/yubiguard/cmd/yubiguard@latest` needs no build step.
vendor:
	go mod vendor

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o ./$(PROJECT) ./cmd/$(PROJECT)

run: build
	sudo ./$(PROJECT) run -config wg0.conf

# The newest tag must be the release tag that internal/version/version.go names
# in the commit that tag points to, or that tag was cut without the bump.
check:
	@files=$$(gofmt -l .); test -z "$$files" || { echo "run gofmt on:" $$files; exit 1; }
	go vet ./...
	go mod tidy -diff
	sh scripts/upstream.sh check
	@tag=$$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null) && \
		git show "$$tag:internal/version/version.go" | grep -qF "var Version = \"$$tag\"" || \
		{ echo "internal/version/version.go does not name $$tag in the commit that tag points to" >&2; exit 1; }

# parallel, with a hard timeout so nothing runs forever
test:
	go test -count=1 -timeout 120s -parallel $$(nproc) -p $$(nproc) ./...

race:
	go test -race -count=1 -timeout 300s -parallel $$(nproc) -p $$(nproc) ./...

# Nothing needs cgo, so every platform builds from any machine.
cross:
	for os in windows darwin freebsd; do GOOS=$$os GOARCH=amd64 CGO_ENABLED=0 go build -o /dev/null ./cmd/$(PROJECT) || exit 1; done

# Rewrites third_party/wireguard from upstream and the patch, for a new upstream commit.
upstream:
	sh scripts/upstream.sh gen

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
	go get paepcke.de/pcscid paepcke.de/sphincs github.com/vishvananda/netlink golang.org/x/term
	go mod tidy

.PHONY: all info vendor build run check test race cross upstream update cloc clean deps
