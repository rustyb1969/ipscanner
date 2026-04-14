package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"ipscanner/internal/sentinel"
)

// main configures scanning, runs probes, and prints results.
func main() {
	targetsFlag := flag.String("targets", "", "Comma-separated target hosts (required)")
	portsFlag := flag.String("ports", "22,80,443", "Comma-separated ports to probe")
	concurrencyFlag := flag.Int("concurrency", 32, "Number of scanning goroutines")
	timeoutFlag := flag.Duration("timeout", time.Second, "Per-probe timeout (for example: 750ms, 2s)")
	logPathFlag := flag.String("log-path", sentinel.DefaultLogPath(), "Relative path for local audit logs")
	flag.Parse()

	targets, err := parseTargets(*targetsFlag)
	if err != nil {
		exitWithError(err)
	}

	ports, err := parsePorts(*portsFlag)
	if err != nil {
		exitWithError(err)
	}

	logger, err := sentinel.NewProbeLogger(*logPathFlag)
	if err != nil {
		exitWithError(err)
	}
	defer func() {
		if closeErr := logger.Close(); closeErr != nil {
			fmt.Fprintf(os.Stderr, "failed to close log file: %v\n", closeErr)
		}
	}()

	scanner, err := sentinel.NewScanner(ports, *timeoutFlag, *concurrencyFlag, logger)
	if err != nil {
		exitWithError(err)
	}

	results, err := scanner.ScanTargets(context.Background(), targets)
	if err != nil {
		exitWithError(err)
	}

	printResults(results)
}

// parseTargets splits and validates a comma-separated target host list.
func parseTargets(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("targets flag is required")
	}

	parts := strings.Split(raw, ",")
	targets := make([]string, 0, len(parts))
	for _, part := range parts {
		target := strings.TrimSpace(part)
		if target == "" {
			continue
		}
		targets = append(targets, target)
	}

	if len(targets) == 0 {
		return nil, errors.New("no valid targets were provided")
	}

	return targets, nil
}

// parsePorts splits and validates a comma-separated TCP port list.
func parsePorts(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("ports cannot be empty")
	}

	parts := strings.Split(raw, ",")
	ports := make([]int, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		port, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q: %w", part, err)
		}
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("port out of range: %d", port)
		}

		ports = append(ports, port)
	}

	if len(ports) == 0 {
		return nil, errors.New("no valid ports were provided")
	}

	return ports, nil
}

// printResults renders probe outcomes to standard output.
func printResults(results []sentinel.ScanResult) {
	for _, result := range results {
		state := "closed"
		if result.Open {
			state = "open"
		}

		if result.Error == "" {
			fmt.Printf("%s:%d %s\n", result.Target, result.Port, state)
			continue
		}

		fmt.Printf("%s:%d %s (%s)\n", result.Target, result.Port, state, result.Error)
	}
}

// exitWithError prints errors and exits with a non-zero status.
func exitWithError(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
