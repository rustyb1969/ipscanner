package sentinel

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDefaultLogPath verifies the default log path stays relative and portable.
func TestDefaultLogPath(t *testing.T) {
	path := DefaultLogPath()
	if filepath.IsAbs(path) {
		t.Fatalf("default log path must be relative: %q", path)
	}

	want := filepath.Join(".", "data", "logs", "sentinel.log")
	if path != want {
		t.Fatalf("unexpected default log path: got %q want %q", path, want)
	}
}

// TestNewProbeLoggerRejectsAbsolutePath verifies absolute log paths are denied.
func TestNewProbeLoggerRejectsAbsolutePath(t *testing.T) {
	absolutePath := filepath.Join(t.TempDir(), "sentinel.log")
	logger, err := NewProbeLogger(absolutePath)
	if err == nil {
		if logger != nil {
			_ = logger.Close()
		}
		t.Fatalf("expected error for absolute path %q", absolutePath)
	}
}

// TestProbeLoggerWritesJSONLines verifies probe records are persisted as JSON lines.
func TestProbeLoggerWritesJSONLines(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get cwd: %v", err)
	}

	tmpDir := t.TempDir()
	relativeTmp, err := filepath.Rel(cwd, tmpDir)
	if err != nil {
		t.Fatalf("failed to compute relative temp dir: %v", err)
	}

	relativeLogPath := filepath.Join(relativeTmp, "data", "logs", "audit.log")
	logger, err := NewProbeLogger(relativeLogPath)
	if err != nil {
		t.Fatalf("failed to create logger: %v", err)
	}

	if err := logger.LogProbe("127.0.0.1", 443, true, nil); err != nil {
		t.Fatalf("failed to write first probe entry: %v", err)
	}
	if err := logger.LogProbe("127.0.0.1", 81, false, errors.New("dial failed")); err != nil {
		t.Fatalf("failed to write second probe entry: %v", err)
	}
	if err := logger.Close(); err != nil {
		t.Fatalf("failed to close logger: %v", err)
	}

	logPath := filepath.Join(tmpDir, "data", "logs", "audit.log")
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read log file: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 log lines, got %d", len(lines))
	}

	var first ProbeLogEntry
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("failed to decode first log line: %v", err)
	}
	if first.Target != "127.0.0.1" || first.Port != 443 || !first.Open || first.Error != "" {
		t.Fatalf("unexpected first entry: %+v", first)
	}

	var second ProbeLogEntry
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("failed to decode second log line: %v", err)
	}
	if second.Target != "127.0.0.1" || second.Port != 81 || second.Open || second.Error == "" {
		t.Fatalf("unexpected second entry: %+v", second)
	}
}
