package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ipscanner/internal/sentinel"
)

// TestRunJSONOutput verifies end-to-end CLI behavior with JSON output and local logging.
func TestRunJSONOutput(t *testing.T) {
	openListener, openPort := startIntegrationListener(t)
	defer func() {
		_ = openListener.Close()
	}()

	closedPort := reserveAndCloseIntegrationPort(t)
	logPath := newRelativeIntegrationLogPath(t)

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	exitCode := run([]string{
		"-targets", "127.0.0.1",
		"-ports", portList(openPort, closedPort),
		"-output", outputJSON,
		"-retries", "0",
		"-max-jobs", "10",
		"-log-path", logPath,
	}, &stdout, &stderr)
	if exitCode != 0 {
		t.Fatalf("expected successful exit code, got %d stderr=%q", exitCode, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr, got %q", stderr.String())
	}

	var results []sentinel.ScanResult
	if err := json.Unmarshal(stdout.Bytes(), &results); err != nil {
		t.Fatalf("failed to decode JSON output: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	resultByPort := map[int]sentinel.ScanResult{}
	for _, result := range results {
		resultByPort[result.Port] = result
	}

	openResult, ok := resultByPort[openPort]
	if !ok || !openResult.Open {
		t.Fatalf("expected open result for port %d, got %+v", openPort, openResult)
	}

	closedResult, ok := resultByPort[closedPort]
	if !ok || closedResult.Open || closedResult.Error == "" {
		t.Fatalf("expected closed result with error for port %d, got %+v", closedPort, closedResult)
	}

	logData, err := os.ReadFile(filepath.Clean(logPath))
	if err != nil {
		t.Fatalf("failed to read integration log file: %v", err)
	}
	logLines := strings.Split(strings.TrimSpace(string(logData)), "\n")
	if len(logLines) != 2 {
		t.Fatalf("expected two local log records, got %d", len(logLines))
	}
}

// TestRunJSONLAndMaxJobs verifies JSONL output and max-jobs enforcement in one command path.
func TestRunJSONLAndMaxJobs(t *testing.T) {
	openListener, openPort := startIntegrationListener(t)
	defer func() {
		_ = openListener.Close()
	}()

	logPath := newRelativeIntegrationLogPath(t)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	exitCode := run([]string{
		"-targets", "127.0.0.1,127.0.0.2",
		"-ports", portList(openPort),
		"-output", outputJSONL,
		"-max-jobs", "1",
		"-log-path", logPath,
	}, &stdout, &stderr)
	if exitCode != 1 {
		t.Fatalf("expected max-jobs failure exit code, got %d", exitCode)
	}
	if !strings.Contains(stderr.String(), "exceeds max-jobs limit") {
		t.Fatalf("expected max-jobs error text, got %q", stderr.String())
	}
}

// newRelativeIntegrationLogPath returns a relative test log path under the package directory.
func newRelativeIntegrationLogPath(t *testing.T) string {
	t.Helper()

	tmpDir := t.TempDir()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}

	relativeTmp, err := filepath.Rel(cwd, tmpDir)
	if err != nil {
		t.Fatalf("failed to compute relative temp path: %v", err)
	}

	return filepath.Join(relativeTmp, "data", "logs", "integration.log")
}

// startIntegrationListener opens one loopback listener and returns its assigned port.
func startIntegrationListener(t *testing.T) (net.Listener, int) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to open integration listener: %v", err)
	}

	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		_ = listener.Close()
		t.Fatalf("listener address is not TCP: %T", listener.Addr())
	}

	return listener, addr.Port
}

// reserveAndCloseIntegrationPort allocates and closes a port to produce a closed endpoint.
func reserveAndCloseIntegrationPort(t *testing.T) int {
	t.Helper()

	listener, port := startIntegrationListener(t)
	if err := listener.Close(); err != nil {
		t.Fatalf("failed to close reserved integration port: %v", err)
	}

	return port
}

// portList converts one or more port numbers into a comma-delimited CLI value.
func portList(ports ...int) string {
	parts := make([]string, 0, len(ports))
	for _, port := range ports {
		parts = append(parts, strconv.Itoa(port))
	}

	return strings.Join(parts, ",")
}
