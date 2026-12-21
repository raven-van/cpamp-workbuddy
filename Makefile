PLUGIN_ID ?= workbuddy
VERSION ?= 0.1.0
GOOS ?= $(shell go env GOOS)
GOARCH ?= $(shell go env GOARCH)

ifeq ($(GOOS),darwin)
	LIB_EXT := .dylib
else ifeq ($(GOOS),windows)
	LIB_EXT := .dll
else
	LIB_EXT := .so
endif

OUT_DIR ?= dist/$(GOOS)/$(GOARCH)
TARGET := $(OUT_DIR)/$(PLUGIN_ID)-v$(VERSION)$(LIB_EXT)
ARCHIVE := dist/$(PLUGIN_ID)_$(VERSION)_$(GOOS)_$(GOARCH).zip
LDFLAGS := -s -w -X github.com/raven-van/cpamp-workbuddy/internal/plugin.Version=$(VERSION)

.PHONY: all build check-symbols package vet test test-abi clean

all: build check-symbols

build:
	@mkdir -p $(OUT_DIR)
	CGO_ENABLED=1 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -mod=readonly -buildmode=c-shared -buildvcs=false -trimpath -ldflags "$(LDFLAGS)" -o $(TARGET) ./cmd/workbuddy-plugin
	@echo "Built $(TARGET)"

check-symbols: build
ifeq ($(GOOS),darwin)
	@nm -gU $(TARGET) | grep -E ' _?cliproxy_plugin_init$$' >/dev/null || (echo "ERROR: cliproxy_plugin_init symbol missing in $(TARGET)" && exit 1)
	@nm -gU $(TARGET) | grep -E ' _?cliproxy_plugin_init$$'
else ifeq ($(GOOS),windows)
	@objdump -p $(TARGET) | grep -E 'cliproxy_plugin_init' >/dev/null || (echo "ERROR: cliproxy_plugin_init symbol missing in $(TARGET)" && exit 1)
	@objdump -p $(TARGET) | grep -E 'cliproxy_plugin_init'
else
	@nm -D --defined-only $(TARGET) | grep -E ' T cliproxy_plugin_init$$' >/dev/null || (echo "ERROR: cliproxy_plugin_init symbol missing in $(TARGET)" && exit 1)
	@nm -D --defined-only $(TARGET) | grep -E ' T cliproxy_plugin_init$$'
endif

package: check-symbols
	@rm -f $(ARCHIVE)
	@zip -j -q $(ARCHIVE) $(TARGET) LICENSE README.md
	@echo "Packaged $(ARCHIVE)"
vet:
	go vet ./...

test:
	go test -race -count=1 -v ./...

test-abi:
	CGO_ENABLED=1 go test -race -count=1 -v ./cmd/workbuddy-plugin

clean:
	rm -rf dist
