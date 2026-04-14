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

// Scanner holds scan settings and dependencies for concurrent probing.
type Scanner struct {
	Ports       []int
	Timeout     time.Duration
	Concurrency int
	Logger      *ProbeLogger
}

// scanJob describes one target and port probing task.
type scanJob struct {
	target string
	port   int
}

// NewScanner validates settings and constructs a Scanner.
func NewScanner(ports []int, timeout time.Duration, concurrency int, logger *ProbeLogger) (*Scanner, error) {
	if len(ports) == 0 {
		return nil, errors.New("at least one port is required")
	}
	if timeout <= 0 {
		return nil, errors.New("timeout must be greater than zero")
	}
	if concurrency <= 0 {
		return nil, errors.New("concurrency must be greater than zero")
	}
	if logger == nil {
		return nil, errors.New("probe logger is required")
	}

	return &Scanner{
		Ports:       ports,
		Timeout:     timeout,
		Concurrency: concurrency,
		Logger:      logger,
	}, nil
}

// ScanTargets probes all target and port combinations using worker goroutines.
func (s *Scanner) ScanTargets(ctx context.Context, targets []string) ([]ScanResult, error) {
	if len(targets) == 0 {
		return nil, errors.New("at least one target is required")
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

			address := net.JoinHostPort(job.target, strconv.Itoa(job.port))
			conn, probeErr := net.DialTimeout("tcp", address, s.Timeout)
			open := probeErr == nil
			if conn != nil {
				_ = conn.Close()
			}

			if logErr := s.Logger.LogProbe(job.target, job.port, open, probeErr); logErr != nil {
				select {
				case errCh <- fmt.Errorf("failed to log probe for %s:%d: %w", job.target, job.port, logErr):
				default:
				}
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
