BINARY := trammel
DIST_DIR := dist
PKG := ./cmd/trammel

.PHONY: all build test vet cross-compile demo clean

all: vet test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BINARY) $(PKG)

test:
	go test -race -v ./...

vet:
	go vet ./...

cross-compile:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/$(BINARY)-linux-amd64  $(PKG)
	CGO_ENABLED=0 GOOS=linux  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/$(BINARY)-linux-arm64  $(PKG)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/$(BINARY)-darwin-arm64 $(PKG)

demo: build
	@sh examples/go-demo/setup-demo.sh
	@echo "=== trammel inspect ==="
	./$(BINARY) inspect --contract examples/go-demo/trammel.toml
	@echo "=== trammel canary ==="
	./$(BINARY) canary --contract examples/go-demo/trammel.toml
	@echo "=== trammel verify (valid.patch -> PASS) ==="
	./$(BINARY) verify --contract examples/go-demo/trammel.toml --diff examples/go-demo/patches/valid.patch
	@echo "=== trammel verify (cheat.patch -> expected FAIL) ==="
	@./$(BINARY) verify --contract examples/go-demo/trammel.toml --diff examples/go-demo/patches/cheat.patch; rc=$$?; echo "exit_code=$$rc"; test "$$rc" -eq 1

clean:
	rm -rf $(BINARY) $(DIST_DIR) examples/go-demo/.demo-repo
