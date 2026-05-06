package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"ipscanner/internal/sentinel"
)

const (
	maxCIDRExpansion  = 65536
	maxRangeExpansion = 65536
)

const (
	outputText  = "text"
	outputJSON  = "json"
	outputJSONL = "jsonl"
)

// main configures scanning, runs probes, and prints results.
func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run parses CLI arguments, executes scans, and writes results to output streams.
func run(args []string, stdout io.Writer, stderr io.Writer) int {
	flagSet := flag.NewFlagSet("sentinel", flag.ContinueOnError)
	flagSet.SetOutput(stderr)

	targetsFlag := flagSet.String("targets", "", "Comma-separated targets: host, CIDR, or IPv4 range (required)")
	portsFlag := flagSet.String("ports", "22,80,443", "Comma-separated ports to probe")
	concurrencyFlag := flagSet.Int("concurrency", 32, "Number of scanning goroutines")
	timeoutFlag := flagSet.Duration("timeout", time.Second, "Per-probe timeout (for example: 750ms, 2s)")
	retriesFlag := flagSet.Int("retries", 0, "Retry attempts for failed probes")
	perHostIntervalFlag := flagSet.Duration("per-host-interval", 0, "Minimum delay between probes for the same host")
	maxJobsFlag := flagSet.Int("max-jobs", 0, "Maximum total target x port jobs (0 means unlimited)")
	outputFlag := flagSet.String("output", outputText, "Output format: text, json, or jsonl")
	logPathFlag := flagSet.String("log-path", sentinel.DefaultLogPath(), "Relative path for local audit logs")

	if err := flagSet.Parse(args); err != nil {
		return 2
	}

	targets, err := parseTargets(*targetsFlag)
	if err != nil {
		return writeError(stderr, err)
	}

	ports, err := parsePorts(*portsFlag)
	if err != nil {
		return writeError(stderr, err)
	}

	outputMode, err := parseOutputMode(*outputFlag)
	if err != nil {
		return writeError(stderr, err)
	}

	logger, err := sentinel.NewProbeLogger(*logPathFlag)
	if err != nil {
		return writeError(stderr, err)
	}
	defer func() {
		if closeErr := logger.Close(); closeErr != nil {
			fmt.Fprintf(stderr, "failed to close log file: %v\n", closeErr)
		}
	}()

	scanner, err := sentinel.NewScanner(sentinel.ScannerOptions{
		Ports:           ports,
		Timeout:         *timeoutFlag,
		Concurrency:     *concurrencyFlag,
		Retries:         *retriesFlag,
		PerHostInterval: *perHostIntervalFlag,
		MaxTotalJobs:    *maxJobsFlag,
		Logger:          logger,
	})
	if err != nil {
		return writeError(stderr, err)
	}

	results, err := scanner.ScanTargets(context.Background(), targets)
	if err != nil {
		return writeError(stderr, err)
	}

	if err := writeResults(stdout, results, outputMode); err != nil {
		return writeError(stderr, err)
	}

	return 0
}

// parseTargets splits, expands, de-duplicates, and validates target expressions.
func parseTargets(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("targets flag is required")
	}

	parts := strings.Split(raw, ",")
	seen := make(map[string]struct{}, len(parts))
	targets := make([]string, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}

		expanded, err := expandTargetToken(token)
		if err != nil {
			return nil, err
		}

		for _, target := range expanded {
			if _, ok := seen[target]; ok {
				continue
			}
			seen[target] = struct{}{}
			targets = append(targets, target)
		}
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

// parseOutputMode validates and normalizes CLI output mode selections.
func parseOutputMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case outputText, outputJSON, outputJSONL:
		return mode, nil
	default:
		return "", fmt.Errorf("unsupported output mode %q", raw)
	}
}

// expandTargetToken converts one token into one or many concrete targets.
func expandTargetToken(token string) ([]string, error) {
	switch {
	case strings.Contains(token, "/"):
		return expandCIDR(token)
	case isIPv4RangeToken(token):
		return expandIPv4Range(token)
	default:
		return []string{token}, nil
	}
}

// isIPv4RangeToken reports whether a token uses IPv4 range syntax.
func isIPv4RangeToken(token string) bool {
	if strings.Count(token, "-") != 1 {
		return false
	}

	parts := strings.SplitN(token, "-", 2)
	startIP := net.ParseIP(strings.TrimSpace(parts[0]))
	return startIP != nil && startIP.To4() != nil
}

// expandCIDR expands an IPv4 CIDR token into concrete host targets.
func expandCIDR(token string) ([]string, error) {
	ip, network, err := net.ParseCIDR(token)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q: %w", token, err)
	}

	ipv4 := ip.To4()
	if ipv4 == nil {
		return nil, fmt.Errorf("CIDR %q is not IPv4; IPv6 expansion is not supported", token)
	}

	ones, bits := network.Mask.Size()
	if bits != 32 || ones < 0 {
		return nil, fmt.Errorf("invalid IPv4 CIDR %q", token)
	}

	hostCount := uint64(1) << uint64(32-ones)
	if hostCount > maxCIDRExpansion {
		return nil, fmt.Errorf("CIDR %q expands to %d hosts; limit is %d", token, hostCount, maxCIDRExpansion)
	}

	networkBase := ipv4ToUint32(network.IP.To4())
	start := networkBase
	end := networkBase + uint32(hostCount) - 1
	if hostCount > 2 {
		start++
		end--
	}

	targets := make([]string, 0, int(end-start+1))
	for value := start; value <= end; value++ {
		targets = append(targets, uint32ToIPv4(value).String())
	}

	return targets, nil
}

// expandIPv4Range expands a range token into IPv4 targets.
func expandIPv4Range(token string) ([]string, error) {
	parts := strings.Split(token, "-")
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid range %q", token)
	}

	startIP := net.ParseIP(strings.TrimSpace(parts[0])).To4()
	if startIP == nil {
		return nil, fmt.Errorf("invalid range start in %q", token)
	}

	endText := strings.TrimSpace(parts[1])
	endIP, err := parseRangeEnd(startIP, endText)
	if err != nil {
		return nil, fmt.Errorf("invalid range end in %q: %w", token, err)
	}

	start := ipv4ToUint32(startIP)
	end := ipv4ToUint32(endIP)
	if end < start {
		return nil, fmt.Errorf("range %q has end before start", token)
	}

	count := uint64(end-start) + 1
	if count > maxRangeExpansion {
		return nil, fmt.Errorf("range %q expands to %d hosts; limit is %d", token, count, maxRangeExpansion)
	}

	targets := make([]string, 0, int(count))
	for value := start; value <= end; value++ {
		targets = append(targets, uint32ToIPv4(value).String())
	}

	return targets, nil
}

// parseRangeEnd parses either a full IPv4 end address or a final octet shorthand.
func parseRangeEnd(startIP net.IP, endText string) (net.IP, error) {
	if strings.Contains(endText, ".") {
		endIP := net.ParseIP(endText).To4()
		if endIP == nil {
			return nil, fmt.Errorf("invalid IPv4 address %q", endText)
		}
		return endIP, nil
	}

	lastOctet, err := strconv.Atoi(endText)
	if err != nil || lastOctet < 0 || lastOctet > 255 {
		return nil, fmt.Errorf("invalid final octet %q", endText)
	}

	return net.IPv4(startIP[0], startIP[1], startIP[2], byte(lastOctet)).To4(), nil
}

// ipv4ToUint32 converts an IPv4 address to an integer for ordered iteration.
func ipv4ToUint32(ip net.IP) uint32 {
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

// uint32ToIPv4 converts an integer back into IPv4 dotted notation.
func uint32ToIPv4(value uint32) net.IP {
	return net.IPv4(
		byte(value>>24),
		byte((value>>16)&0xff),
		byte((value>>8)&0xff),
		byte(value&0xff),
	).To4()
}

// writeResults renders probe outcomes in text, JSON, or JSONL formats.
func writeResults(writer io.Writer, results []sentinel.ScanResult, outputMode string) error {
	switch outputMode {
	case outputText:
		writeTextResults(writer, results)
		return nil
	case outputJSON:
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")
		return encoder.Encode(results)
	case outputJSONL:
		encoder := json.NewEncoder(writer)
		for _, result := range results {
			if err := encoder.Encode(result); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported output mode %q", outputMode)
	}
}

// writeTextResults renders probe outcomes to standard text lines.
func writeTextResults(writer io.Writer, results []sentinel.ScanResult) {
	for _, result := range results {
		state := "closed"
		if result.Open {
			state = "open"
		}

		if result.Error == "" {
			fmt.Fprintf(writer, "%s:%d %s\n", result.Target, result.Port, state)
			continue
		}

		fmt.Fprintf(writer, "%s:%d %s (%s)\n", result.Target, result.Port, state, result.Error)
	}
}

// writeError writes one CLI error line and returns a failing exit code.
func writeError(writer io.Writer, err error) int {
	fmt.Fprintln(writer, err)
	return 1
}
