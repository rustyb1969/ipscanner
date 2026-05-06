APP_NAME := sentinel
CMD_PATH := ./cmd/sentinel
BIN_DIR := ./bin
DIST_DIR := ./dist
VERSION ?= dev

RELEASE_DIR := $(DIST_DIR)/v$(VERSION)
RELEASE_LINUX_BIN := $(RELEASE_DIR)/$(APP_NAME)-v$(VERSION)-linux-amd64
RELEASE_WINDOWS_BIN := $(RELEASE_DIR)/$(APP_NAME)-v$(VERSION)-windows-amd64.exe

.PHONY: build build-linux build-windows release release-linux release-windows checksums clean

build:
	mkdir -p $(BIN_DIR)
	go build -o $(BIN_DIR)/$(APP_NAME) $(CMD_PATH)

build-linux:
	mkdir -p $(BIN_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $(BIN_DIR)/$(APP_NAME)-linux-amd64 $(CMD_PATH)

build-windows:
	mkdir -p $(BIN_DIR)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o $(BIN_DIR)/$(APP_NAME)-windows-amd64.exe $(CMD_PATH)

release: release-linux release-windows checksums

release-linux:
	mkdir -p $(RELEASE_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $(RELEASE_LINUX_BIN) $(CMD_PATH)

release-windows:
	mkdir -p $(RELEASE_DIR)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o $(RELEASE_WINDOWS_BIN) $(CMD_PATH)

checksums:
	cd $(RELEASE_DIR) && sha256sum $(APP_NAME)-v$(VERSION)-linux-amd64 $(APP_NAME)-v$(VERSION)-windows-amd64.exe > SHA256SUMS

clean:
	rm -rf $(BIN_DIR) $(DIST_DIR)
