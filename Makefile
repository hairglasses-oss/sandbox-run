SHELL := /bin/bash
.SHELLFLAGS := -o pipefail -c

.PHONY: test vet build fmt

# Runs the whole suite verbosely and prints the pass, skip and fail counts
# (the "escape suite:" line) together with every ESCAPE-RESULT row.
test:
	go test ./... -count=1 -v 2>&1 | grep -E '^(ESCAPE-RESULT|escape suite:|ok|FAIL|---)' | grep -vE '^--- PASS'

vet:
	go vet ./...
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "gofmt needed"; exit 1; }

build:
	go build -o bin/sandbox-run ./cmd/sandbox-run

fmt:
	gofmt -w .
