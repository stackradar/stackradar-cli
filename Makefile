GO_PACKAGES := ./cmd/... ./internal/...
FUZZTIME ?= 30s
NPM_VERSION ?= 0.0.0-next
TOOLS_MODFILE := tools/go.mod
GOLANGCI_LINT ?= go tool -modfile=$(TOOLS_MODFILE) github.com/golangci/golangci-lint/v2/cmd/golangci-lint
GORELEASER ?= go tool -modfile=$(TOOLS_MODFILE) github.com/goreleaser/goreleaser/v2
GOVULNCHECK ?= go tool -modfile=$(TOOLS_MODFILE) golang.org/x/vuln/cmd/govulncheck

.PHONY: build fmt fmt-check fuzz govulncheck lint npm-packages release-check snapshot test test-npm test-race vet

build:
	go build -o bin/stackradar ./cmd/stackradar

fmt:
	gofmt -w .

fmt-check:
	test -z "$$(gofmt -l .)"

fuzz:
	for target in $$(go test ./internal/upload -list '^Fuzz' | grep '^Fuzz'); do \
		go test ./internal/upload -run '^$$' -fuzz "^$$target\$$" -fuzztime $(FUZZTIME) || exit 1; \
	done

lint:
	$(GOLANGCI_LINT) run $(GO_PACKAGES)

govulncheck:
	$(GOVULNCHECK) $(GO_PACKAGES)

# Builds and packs the npm packages from the archives in dist/, such as those of make snapshot.
npm-packages:
	node scripts/npm-packages.mjs $(NPM_VERSION) dist dist/npm
	rm -rf dist/npm-tarballs
	mkdir -p dist/npm-tarballs
	for dir in dist/npm/*/; do npm pack --pack-destination dist/npm-tarballs "$$dir" || exit 1; done

release-check:
	$(GORELEASER) check

snapshot:
	$(GORELEASER) release --snapshot --clean --skip=publish,sign

test:
	go test $(GO_PACKAGES)

test-npm:
	node --test scripts/npm-packages.test.mjs

test-race:
	go test -race -shuffle=on $(GO_PACKAGES)

vet:
	go vet $(GO_PACKAGES)
