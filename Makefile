BINARY  := pkgtrust
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build test cover lint fmt vet demo clean

all: lint test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/pkgtrust

test:
	go test -race ./...

cover:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

lint: fmt vet
	golangci-lint run ./...

fmt:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run gofmt -w ." && exit 1)

vet:
	go vet ./...

# Records docs/assets/demo.gif with https://github.com/charmbracelet/vhs
demo: build
	vhs docs/assets/demo.tape

clean:
	rm -rf bin coverage.out
