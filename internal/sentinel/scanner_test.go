package sentinel

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestNewScannerValidation verifies constructor input validation.
func TestNewScannerValidation(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get cwd: %v", err)
	}

	tmpDir := t.TempDir()
	relativeTmp, err := filepath.Rel(cwd, tmpDir)
	if err != nil {
		t.Fatalf("failed to compute relative temp dir: %v", err)
	}

	logger, err := NewProbeLogger(filepath.Join(relativeTmp, "scan.log"))
	if err != nil {
		t.Fatalf("failed to create logger: %v", err)
	}
	defer func() {
		_ = logger.Close()
	}()

	if _, err := NewScanner(nil, time.Second, 1, logger); err == nil {
		t.Fatal("expected error when no ports are provided")
	}
	if _, err := NewScanner([]int{80}, 0, 1, logger); err == nil {
		t.Fatal("expected error when timeout is zero")
	}
	if _, err := NewScanner([]int{80}, time.Second, 0, logger); err == nil {
		t.Fatal("expected error when concurrency is zero")
	}
	if _, err := NewScanner([]int{80}, time.Second, 1, nil); err == nil {
		t.Fatal("expected error when logger is nil")
	}
}

// TestScanTargetsValidation verifies scan input validation for empty target sets.
func TestScanTargetsValidation(t *testing.T) {
	logger := newTestLogger(t)
	defer func() {
		_ = logger.Close()
	}()

	scanner, err := NewScanner([]int{80}, time.Second, 2, logger)
	if err != nil {
		t.Fatalf("failed to create scanner: %v", err)
	}

	if _, err := scanner.ScanTargets(context.Background(), nil); err == nil {
		t.Fatal("expected error for empty targets")
	}
}

// TestScanTargetsOpenAndClosedPorts verifies scanner output for reachable and unreachable ports.
func TestScanTargetsOpenAndClosedPorts(t *testing.T) {
	openListener, openPort := startTestListener(t)
	defer func() {
		_ = openListener.Close()
	}()

	closedPort := reserveAndClosePort(t)
	logger := newTestLogger(t)
	defer func() {
		_ = logger.Close()
	}()

	scanner, err := NewScanner([]int{closedPort, openPort}, 500*time.Millisecond, 4, logger)
	if err != nil {
		t.Fatalf("failed to create scanner: %v", err)
	}

	results, err := scanner.ScanTargets(context.Background(), []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("scan returned error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	if results[0].Port > results[1].Port {
		t.Fatalf("results are not sorted by port: %+v", results)
	}

	resultByPort := map[int]ScanResult{}
	for _, result := range results {
		resultByPort[result.Port] = result
	}

	openResult, ok := resultByPort[openPort]
	if !ok {
		t.Fatalf("missing open port result for %d", openPort)
	}
	if !openResult.Open {
		t.Fatalf("expected port %d to be open, got %+v", openPort, openResult)
	}

	closedResult, ok := resultByPort[closedPort]
	if !ok {
		t.Fatalf("missing closed port result for %d", closedPort)
	}
	if closedResult.Open {
		t.Fatalf("expected port %d to be closed, got %+v", closedPort, closedResult)
	}
	if closedResult.Error == "" {
		t.Fatalf("expected closed port result to include an error: %+v", closedResult)
	}
}

// newTestLogger creates a probe logger using a temporary relative path.
func newTestLogger(t *testing.T) *ProbeLogger {
	t.Helper()

	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get cwd: %v", err)
	}

	tmpDir := t.TempDir()
	relativeTmp, err := filepath.Rel(cwd, tmpDir)
	if err != nil {
		t.Fatalf("failed to compute relative temp dir: %v", err)
	}

	logger, err := NewProbeLogger(filepath.Join(relativeTmp, "data", "logs", "sentinel.log"))
	if err != nil {
		t.Fatalf("failed to create probe logger: %v", err)
	}

	return logger
}

// startTestListener opens a loopback listener and returns its port.
func startTestListener(t *testing.T) (net.Listener, int) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to open test listener: %v", err)
	}

	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		_ = listener.Close()
		t.Fatalf("listener address is not TCP: %T", listener.Addr())
	}

	return listener, addr.Port
}

// reserveAndClosePort allocates then closes a port to produce an unreachable target.
func reserveAndClosePort(t *testing.T) int {
	t.Helper()

	listener, port := startTestListener(t)
	if err := listener.Close(); err != nil {
		t.Fatalf("failed to close reserved listener: %v", err)
	}

	return port
}
