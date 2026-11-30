# Run `make check` before handing work back. It runs every check CI runs except the Docker build,
# the image scan and the release snapshot (`make release-check`, which needs goreleaser).

GO ?= go
FUZZTIME ?= 10s
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: check build fmt fmt-check tidy-check vet lint vuln test e2e fuzz actionlint cover release-check

check: fmt-check tidy-check vet build lint test e2e fuzz vuln actionlint

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/ ./cmd/...

fmt:
	gofmt -s -w .
	goimports -local github.com/otus-foss/relay-server -w .

fmt-check:
	@set -e; \
	a="$$(gofmt -s -l .)"; \
	b="$$(goimports -local github.com/otus-foss/relay-server -l .)"; \
	out="$$(printf '%s\n%s\n' "$$a" "$$b" | sed '/^$$/d' | sort -u)"; \
	if [ -n "$$out" ]; then echo "Not formatted, run make fmt:"; echo "$$out"; exit 1; fi

tidy-check:
	$(GO) mod tidy -diff

vet:
	$(GO) vet ./...

lint:
	golangci-lint run ./...

vuln:
	govulncheck ./...

# Every package but e2e, which `make e2e` runs.
test:
	$(GO) test -race -shuffle=on -covermode=atomic -coverprofile=coverage.out $$($(GO) list ./... | grep -v '/e2e$$')
	@$(GO) tool cover -func=coverage.out | tail -n 1

# End-to-end tests: the relay in the test process with a fake image host, and the built binary
# (skipped with -short). Not part of `make test`: `make check` and the CI e2e job run them, once,
# without caching.
e2e:
	$(GO) test -race -count=1 ./e2e/...

cover: test
	$(GO) tool cover -html=coverage.out -o coverage.html

# Runs every fuzz target for FUZZTIME each.
fuzz:
	FUZZTIME=$(FUZZTIME) GO=$(GO) ./scripts/fuzz.sh

actionlint:
	actionlint -color

# Checks the GoReleaser config and builds every release target into dist/, without signing or
# publishing. SBOMs are made only when syft is installed.
release-check:
	goreleaser check
	goreleaser release --snapshot --clean --skip=sign$$(command -v syft >/dev/null || echo ,sbom)
