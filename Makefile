GO ?= go
BIN ?= bin
GOLANGCI ?= golangci-lint

.PHONY: all build test vet lint cover demo vuln clean

all: test lint build

build:
	mkdir -p $(BIN)
	$(GO) build -o $(BIN)/broker ./cmd/broker
	$(GO) build -o $(BIN)/demo ./cmd/demo

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

lint: vet
	$(GOLANGCI) run ./...

cover:
	$(GO) test -coverprofile=coverage.out -coverpkg=./... ./...
	$(GO) tool cover -func=coverage.out

demo:
	$(GO) run ./cmd/demo

vuln:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

clean:
	rm -rf $(BIN) data coverage.out coverage.html
