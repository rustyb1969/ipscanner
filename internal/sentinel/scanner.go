package sentinel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"
)

// ScanResult represents the outcome of probing one target and port.
type ScanResult struct {
	Target string
	Port   int
	Open   bool
	Error  string
}

// scanJob describes one target and port probing task.
type scanJob struct {
	target string
	port   int
}

// ScannerOptions defines configurable behavior for concurrent probe execution.
type ScannerOptions struct {
	Ports           []int
	Timeout         time.Duration
	Concurrency     int
	Retries         int
	PerHostInterval time.Duration
	MaxTotalJobs    int
	Logger          *ProbeLogger
}

// Scanner holds scan settings and dependencies for concurrent probing.
type Scanner struct {
	Ports           []int
	Timeout         time.Duration
	Concurrency     int
	Retries         int
	PerHostInterval time.Duration
	MaxTotalJobs    int
	Logger          *ProbeLogger

	hostRateMu   sync.Mutex
	hostNextSlot map[string]time.Time
}

// NewScanner validates settings and constructs a Scanner from options.
func NewScanner(options ScannerOptions) (*Scanner, error) {
	if len(options.Ports) == 0 {
		return nil, errors.New("at least one port is required")
	}
	if options.Timeout <= 0 {
		return nil, errors.New("timeout must be greater than zero")
	}
	if options.Concurrency <= 0 {
		return nil, errors.New("concurrency must be greater than zero")
	}
	if options.Retries < 0 {
		return nil, errors.New("retries cannot be negative")
	}
	if options.PerHostInterval < 0 {
		return nil, errors.New("per-host interval cannot be negative")
	}
	if options.MaxTotalJobs < 0 {
		return nil, errors.New("max total jobs cannot be negative")
	}
	if options.Logger == nil {
		return nil, errors.New("probe logger is required")
	}

	return &Scanner{
		Ports:           options.Ports,
		Timeout:         options.Timeout,
		Concurrency:     options.Concurrency,
		Retries:         options.Retries,
		PerHostInterval: options.PerHostInterval,
		MaxTotalJobs:    options.MaxTotalJobs,
		Logger:          options.Logger,
		hostNextSlot:    make(map[string]time.Time),
	}, nil
}

// ScanTargets probes all target and port combinations using worker goroutines.
func (s *Scanner) ScanTargets(ctx context.Context, targets []string) ([]ScanResult, error) {
	if len(targets) == 0 {
		return nil, errors.New("at least one target is required")
	}
	totalJobs := len(targets) * len(s.Ports)
	if s.MaxTotalJobs > 0 && totalJobs > s.MaxTotalJobs {
		return nil, fmt.Errorf("requested %d scan jobs exceeds max-jobs limit %d", totalJobs, s.MaxTotalJobs)
	}

	jobs := make(chan scanJob)
	results := make(chan ScanResult)
	errCh := make(chan error, 1)

	var workers sync.WaitGroup
	for i := 0; i < s.Concurrency; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			s.runWorker(ctx, jobs, results, errCh)
		}()
	}

	go func() {
		defer close(jobs)
		for _, target := range targets {
			for _, port := range s.Ports {
				select {
				case <-ctx.Done():
					return
				case jobs <- scanJob{target: target, port: port}:
				}
			}
		}
	}()

	go func() {
		workers.Wait()
		close(results)
	}()

	collected := make([]ScanResult, 0, len(targets)*len(s.Ports))
	for result := range results {
		collected = append(collected, result)
	}

	select {
	case err := <-errCh:
		return nil, err
	default:
	}

	sort.Slice(collected, func(i, j int) bool {
		if collected[i].Target == collected[j].Target {
			return collected[i].Port < collected[j].Port
		}
		return collected[i].Target < collected[j].Target
	})

	return collected, nil
}

// runWorker executes probe jobs and logs each network interrogation attempt.
func (s *Scanner) runWorker(ctx context.Context, jobs <-chan scanJob, results chan<- ScanResult, errCh chan<- error) {
	for {
		select {
		case <-ctx.Done():
			return
		case job, ok := <-jobs:
			if !ok {
				return
			}

			open, probeErr, attemptErr := s.probeWithRetry(ctx, job.target, job.port)
			if attemptErr != nil {
				select {
				case errCh <- attemptErr:
				default:
				}
				return
			}

			result := ScanResult{
				Target: job.target,
				Port:   job.port,
				Open:   open,
			}
			if probeErr != nil {
				result.Error = probeErr.Error()
			}

			select {
			case <-ctx.Done():
				return
			case results <- result:
			}
		}
	}
}

// probeWithRetry attempts one probe with optional retries and host pacing.
func (s *Scanner) probeWithRetry(ctx context.Context, target string, port int) (bool, error, error) {
	address := net.JoinHostPort(target, strconv.Itoa(port))
	var probeErr error

	for attempt := 0; attempt <= s.Retries; attempt++ {
		if err := s.waitForHostSlot(ctx, target); err != nil {
			return false, nil, err
		}

		conn, dialErr := net.DialTimeout("tcp", address, s.Timeout)
		probeErr = dialErr
		if conn != nil {
			_ = conn.Close()
		}
		if logErr := s.Logger.LogProbe(target, port, dialErr == nil, dialErr); logErr != nil {
			return false, nil, fmt.Errorf("failed to log probe attempt %d for %s:%d: %w", attempt+1, target, port, logErr)
		}
		if dialErr == nil {
			return true, nil, nil
		}
	}

	return false, probeErr, nil
}

// waitForHostSlot enforces a minimum interval between probes per target host.
func (s *Scanner) waitForHostSlot(ctx context.Context, target string) error {
	if s.PerHostInterval == 0 {
		return nil
	}

	now := time.Now()

	s.hostRateMu.Lock()
	slot := now
	if next, ok := s.hostNextSlot[target]; ok && next.After(now) {
		slot = next
	}
	s.hostNextSlot[target] = slot.Add(s.PerHostInterval)
	s.hostRateMu.Unlock()

	wait := time.Until(slot)
	if wait <= 0 {
		return nil
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
