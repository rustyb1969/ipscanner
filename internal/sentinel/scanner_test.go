package sentinel

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestNewScannerValidation verifies constructor input validation.
func TestNewScannerValidation(t *testing.T) {
	logger, _ := newTestLoggerWithPath(t)
	defer func() {
		_ = logger.Close()
	}()

	if _, err := NewScanner(ScannerOptions{
		Timeout:     time.Second,
		Concurrency: 1,
		Logger:      logger,
	}); err == nil {
		t.Fatal("expected error when no ports are provided")
	}
	if _, err := NewScanner(ScannerOptions{
		Ports:       []int{80},
		Timeout:     0,
		Concurrency: 1,
		Logger:      logger,
	}); err == nil {
		t.Fatal("expected error when timeout is zero")
	}
	if _, err := NewScanner(ScannerOptions{
		Ports:       []int{80},
		Timeout:     time.Second,
		Concurrency: 0,
		Logger:      logger,
	}); err == nil {
		t.Fatal("expected error when concurrency is zero")
	}
	if _, err := NewScanner(ScannerOptions{
		Ports:       []int{80},
		Timeout:     time.Second,
		Concurrency: 1,
		Retries:     -1,
		Logger:      logger,
	}); err == nil {
		t.Fatal("expected error when retries is negative")
	}
	if _, err := NewScanner(ScannerOptions{
		Ports:           []int{80},
		Timeout:         time.Second,
		Concurrency:     1,
		PerHostInterval: -1,
		Logger:          logger,
	}); err == nil {
		t.Fatal("expected error when per-host interval is negative")
	}
	if _, err := NewScanner(ScannerOptions{
		Ports:        []int{80},
		Timeout:      time.Second,
		Concurrency:  1,
		MaxTotalJobs: -1,
		Logger:       logger,
	}); err == nil {
		t.Fatal("expected error when max total jobs is negative")
	}
	if _, err := NewScanner(ScannerOptions{
		Ports:       []int{80},
		Timeout:     time.Second,
		Concurrency: 1,
		Logger:      nil,
	}); err == nil {
		t.Fatal("expected error when logger is nil")
	}
}

// TestScanTargetsValidation verifies scan input validation for empty target sets.
func TestScanTargetsValidation(t *testing.T) {
	logger, _ := newTestLoggerWithPath(t)
	defer func() {
		_ = logger.Close()
	}()

	scanner, err := NewScanner(ScannerOptions{
		Ports:       []int{80},
		Timeout:     time.Second,
		Concurrency: 2,
		Logger:      logger,
	})
	if err != nil {
		t.Fatalf("failed to create scanner: %v", err)
	}

	if _, err := scanner.ScanTargets(context.Background(), nil); err == nil {
		t.Fatal("expected error for empty targets")
	}
}

// TestScanTargetsMaxJobsValidation verifies scan limits reject oversized plans.
func TestScanTargetsMaxJobsValidation(t *testing.T) {
	logger, _ := newTestLoggerWithPath(t)
	defer func() {
		_ = logger.Close()
	}()

	scanner, err := NewScanner(ScannerOptions{
		Ports:        []int{22, 80},
		Timeout:      time.Second,
		Concurrency:  2,
		MaxTotalJobs: 1,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("failed to create scanner: %v", err)
	}

	_, err = scanner.ScanTargets(context.Background(), []string{"127.0.0.1"})
	if err == nil || !strings.Contains(err.Error(), "exceeds max-jobs limit") {
		t.Fatalf("expected max-jobs validation error, got %v", err)
	}
}

// TestScanTargetsOpenAndClosedPorts verifies scanner output for reachable and unreachable ports.
func TestScanTargetsOpenAndClosedPorts(t *testing.T) {
	openListener, openPort := startTestListener(t)
	defer func() {
		_ = openListener.Close()
	}()

	closedPort := reserveAndClosePort(t)
	logger, _ := newTestLoggerWithPath(t)
	defer func() {
		_ = logger.Close()
	}()

	scanner, err := NewScanner(ScannerOptions{
		Ports:       []int{closedPort, openPort},
		Timeout:     500 * time.Millisecond,
		Concurrency: 4,
		Logger:      logger,
	})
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

// TestScanTargetsRetriesLogEveryAttempt verifies retries generate separate probe logs.
func TestScanTargetsRetriesLogEveryAttempt(t *testing.T) {
	closedPort := reserveAndClosePort(t)
	logger, absoluteLogPath := newTestLoggerWithPath(t)
	defer func() {
		_ = logger.Close()
	}()

	scanner, err := NewScanner(ScannerOptions{
		Ports:       []int{closedPort},
		Timeout:     100 * time.Millisecond,
		Concurrency: 1,
		Retries:     2,
		Logger:      logger,
	})
	if err != nil {
		t.Fatalf("failed to create scanner: %v", err)
	}

	results, err := scanner.ScanTargets(context.Background(), []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("scan returned error: %v", err)
	}
	if len(results) != 1 || results[0].Open {
		t.Fatalf("expected one closed result, got %+v", results)
	}

	if err := logger.Close(); err != nil {
		t.Fatalf("failed to close logger: %v", err)
	}
	data, err := os.ReadFile(absoluteLogPath)
	if err != nil {
		t.Fatalf("failed to read scanner log output: %v", err)
	}
	logLines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(logLines) != 3 {
		t.Fatalf("expected 3 log lines for 1 initial try + 2 retries, got %d", len(logLines))
	}
}

// TestScanTargetsPerHostInterval verifies host-level pacing throttles back-to-back probes.
func TestScanTargetsPerHostInterval(t *testing.T) {
	closedPortA := reserveAndClosePort(t)
	closedPortB := reserveAndClosePort(t)
	logger, _ := newTestLoggerWithPath(t)
	defer func() {
		_ = logger.Close()
	}()

	scanner, err := NewScanner(ScannerOptions{
		Ports:           []int{closedPortA, closedPortB},
		Timeout:         50 * time.Millisecond,
		Concurrency:     2,
		PerHostInterval: 120 * time.Millisecond,
		Logger:          logger,
	})
	if err != nil {
		t.Fatalf("failed to create scanner: %v", err)
	}

	start := time.Now()
	_, err = scanner.ScanTargets(context.Background(), []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("scan returned error: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 100*time.Millisecond {
		t.Fatalf("expected host pacing delay to apply; elapsed=%v", elapsed)
	}
}

// newTestLoggerWithPath creates a probe logger and returns its absolute file path.
func newTestLoggerWithPath(t *testing.T) (*ProbeLogger, string) {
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

	relativeLogPath := filepath.Join(relativeTmp, "data", "logs", "sentinel.log")
	logger, err := NewProbeLogger(relativeLogPath)
	if err != nil {
		t.Fatalf("failed to create probe logger: %v", err)
	}

	return logger, filepath.Join(cwd, relativeLogPath)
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
