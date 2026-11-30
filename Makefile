# Run `make check` before handing work back. It runs every check CI runs except the Docker build
# and image scan.

GO ?= go
FUZZTIME ?= 10s
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: check build fmt fmt-check vet lint vuln test fuzz actionlint cover

check: fmt-check vet lint test fuzz vuln actionlint

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/ ./cmd/...

fmt:
	gofmt -s -w .
	goimports -local github.com/otus-foss/relay-server -w .

fmt-check:
	@out="$$(gofmt -s -l . ; goimports -local github.com/otus-foss/relay-server -l .)"; \
	if [ -n "$$out" ]; then echo "Not formatted, run make fmt:"; echo "$$out" | sort -u; exit 1; fi

vet:
	$(GO) vet ./...

lint:
	golangci-lint run ./...

vuln:
	govulncheck ./...

test:
	$(GO) test -race -shuffle=on -covermode=atomic -coverprofile=coverage.out ./...
	@$(GO) tool cover -func=coverage.out | tail -n 1

cover: test
	$(GO) tool cover -html=coverage.out -o coverage.html

# Runs every fuzz target for FUZZTIME each.
fuzz:
	FUZZTIME=$(FUZZTIME) GO=$(GO) ./scripts/fuzz.sh

actionlint:
	actionlint -color
