GO ?= go
STATICCHECK_VERSION ?= 2026.2.2
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/episki/sensor/internal/version.Version=$(VERSION)

.PHONY: all build test fmt vet staticcheck cross snapshot osquery clean

all: test build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/episki-sensor ./cmd/episki-sensor

fmt:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run gofmt -w ." && exit 1)

vet:
	$(GO) vet ./...

staticcheck:
	$(GO) run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) ./...

test: fmt vet staticcheck
	$(GO) test -race -count=1 ./...

cross:
	@for os in linux darwin windows; do for arch in amd64 arm64; do \
		echo "$$os/$$arch"; GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 $(GO) build -trimpath -o /dev/null ./cmd/episki-sensor || exit 1; \
	done; done

# The pinned osquery every package bundles (packaging/osquery.lock).
osquery:
	scripts/fetch-osquery.sh all

snapshot:
	goreleaser release --snapshot --clean --skip=publish,sign,docker

clean:
	rm -rf bin dist build
