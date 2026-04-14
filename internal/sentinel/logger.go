package sentinel

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ProbeLogEntry captures one transparent network interrogation attempt.
type ProbeLogEntry struct {
	Timestamp string `json:"timestamp"`
	Target    string `json:"target"`
	Port      int    `json:"port"`
	Open      bool   `json:"open"`
	Error     string `json:"error,omitempty"`
}

// ProbeLogger writes newline-delimited JSON probe records to local storage.
type ProbeLogger struct {
	mu   sync.Mutex
	file *os.File
	enc  *json.Encoder
}

// DefaultLogPath returns Sentinel's relative and portable log location.
func DefaultLogPath() string {
	return filepath.Join(".", "data", "logs", "sentinel.log")
}

// NewProbeLogger creates a local-only logger for probe activity.
func NewProbeLogger(path string) (*ProbeLogger, error) {
	if filepath.IsAbs(path) {
		return nil, errors.New("absolute log paths are not allowed")
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}

	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}

	return &ProbeLogger{
		file: file,
		enc:  json.NewEncoder(file),
	}, nil
}

// LogProbe writes a single probe record as JSON for local auditing.
func (l *ProbeLogger) LogProbe(target string, port int, open bool, probeErr error) error {
	entry := ProbeLogEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Target:    target,
		Port:      port,
		Open:      open,
	}
	if probeErr != nil {
		entry.Error = probeErr.Error()
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	return l.enc.Encode(entry)
}

// Close flushes and closes the logger file descriptor.
func (l *ProbeLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file == nil {
		return nil
	}

	err := l.file.Close()
	l.file = nil
	return err
}
