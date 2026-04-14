APP_NAME := sentinel
CMD_PATH := ./cmd/sentinel
BIN_DIR := ./bin

.PHONY: build build-linux build-windows clean

build:
	go build -o $(BIN_DIR)/$(APP_NAME) $(CMD_PATH)

build-linux:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $(BIN_DIR)/$(APP_NAME)-linux-amd64 $(CMD_PATH)

build-windows:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o $(BIN_DIR)/$(APP_NAME)-windows-amd64.exe $(CMD_PATH)

clean:
	rm -rf $(BIN_DIR)
