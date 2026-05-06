package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"ipscanner/internal/sentinel"
)

// TestParseTargetsValid verifies that target parsing trims and filters entries.
func TestParseTargetsValid(t *testing.T) {
	targets, err := parseTargets(" 127.0.0.1, example.com , ,localhost, 127.0.0.1 ")
	if err != nil {
		t.Fatalf("parseTargets returned error: %v", err)
	}

	want := []string{"127.0.0.1", "example.com", "localhost"}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("unexpected targets: got %v want %v", targets, want)
	}
}

// TestParseTargetsErrors verifies target parsing rejects empty input.
func TestParseTargetsErrors(t *testing.T) {
	cases := []string{"", "   ", ",, ,"}
	for _, input := range cases {
		_, err := parseTargets(input)
		if err == nil {
			t.Fatalf("expected parseTargets error for input %q", input)
		}
	}
}

// TestParseTargetsExpandsCIDR verifies CIDR expressions expand to host addresses.
func TestParseTargetsExpandsCIDR(t *testing.T) {
	targets, err := parseTargets("192.168.1.0/30")
	if err != nil {
		t.Fatalf("parseTargets returned error: %v", err)
	}

	want := []string{"192.168.1.1", "192.168.1.2"}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("unexpected CIDR expansion: got %v want %v", targets, want)
	}
}

// TestParseTargetsExpandsRange verifies range expressions expand to inclusive hosts.
func TestParseTargetsExpandsRange(t *testing.T) {
	targets, err := parseTargets("10.0.0.10-12,10.0.0.20-10.0.0.21")
	if err != nil {
		t.Fatalf("parseTargets returned error: %v", err)
	}

	want := []string{"10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.20", "10.0.0.21"}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("unexpected range expansion: got %v want %v", targets, want)
	}
}

// TestParseTargetsKeepsHyphenHost verifies hostnames with hyphens are not parsed as ranges.
func TestParseTargetsKeepsHyphenHost(t *testing.T) {
	targets, err := parseTargets("node-1.local, node-2.local")
	if err != nil {
		t.Fatalf("parseTargets returned error: %v", err)
	}

	want := []string{"node-1.local", "node-2.local"}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("unexpected hostname parsing: got %v want %v", targets, want)
	}
}

// TestParseTargetsRangeErrors verifies invalid ranges are rejected.
func TestParseTargetsRangeErrors(t *testing.T) {
	cases := []string{
		"10.0.0.12-10",
		"10.0.0.12-10.0.0.1",
		"10.0.0.1-300",
	}

	for _, input := range cases {
		if _, err := parseTargets(input); err == nil {
			t.Fatalf("expected parseTargets error for range input %q", input)
		}
	}
}

// TestParsePortsValid verifies port parsing handles trimming and conversion.
func TestParsePortsValid(t *testing.T) {
	ports, err := parsePorts(" 22, 80 ,443 ")
	if err != nil {
		t.Fatalf("parsePorts returned error: %v", err)
	}

	want := []int{22, 80, 443}
	if !reflect.DeepEqual(ports, want) {
		t.Fatalf("unexpected ports: got %v want %v", ports, want)
	}
}

// TestParsePortsErrors verifies port parsing rejects invalid values.
func TestParsePortsErrors(t *testing.T) {
	cases := []string{"", " ", "abc", "0", "65536", ",,,", "22,notaport"}
	for _, input := range cases {
		_, err := parsePorts(input)
		if err == nil {
			t.Fatalf("expected parsePorts error for input %q", input)
		}
	}
}

// TestParseOutputMode verifies output format values are validated.
func TestParseOutputMode(t *testing.T) {
	cases := []struct {
		raw      string
		expected string
		wantErr  bool
	}{
		{raw: "text", expected: outputText},
		{raw: "JSON", expected: outputJSON},
		{raw: "jsonl", expected: outputJSONL},
		{raw: "xml", wantErr: true},
	}

	for _, tc := range cases {
		got, err := parseOutputMode(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("expected parseOutputMode error for input %q", tc.raw)
			}
			continue
		}

		if err != nil {
			t.Fatalf("parseOutputMode returned error for input %q: %v", tc.raw, err)
		}
		if got != tc.expected {
			t.Fatalf("unexpected output mode for input %q: got %q want %q", tc.raw, got, tc.expected)
		}
	}
}

// TestWriteResultsText verifies plain text rendering includes target, port, and state.
func TestWriteResultsText(t *testing.T) {
	var buffer bytes.Buffer
	results := []sentinel.ScanResult{
		{Target: "127.0.0.1", Port: 22, Open: true},
		{Target: "127.0.0.1", Port: 23, Open: false, Error: "connection refused"},
	}

	if err := writeResults(&buffer, results, outputText); err != nil {
		t.Fatalf("writeResults returned error: %v", err)
	}

	text := buffer.String()
	if !strings.Contains(text, "127.0.0.1:22 open") {
		t.Fatalf("text output missing open result: %q", text)
	}
	if !strings.Contains(text, "127.0.0.1:23 closed (connection refused)") {
		t.Fatalf("text output missing closed result: %q", text)
	}
}

// TestWriteResultsJSON verifies JSON rendering emits a decodable array payload.
func TestWriteResultsJSON(t *testing.T) {
	var buffer bytes.Buffer
	input := []sentinel.ScanResult{{Target: "127.0.0.1", Port: 80, Open: true}}

	if err := writeResults(&buffer, input, outputJSON); err != nil {
		t.Fatalf("writeResults returned error: %v", err)
	}

	var decoded []sentinel.ScanResult
	if err := json.Unmarshal(buffer.Bytes(), &decoded); err != nil {
		t.Fatalf("failed to decode JSON output: %v", err)
	}
	if !reflect.DeepEqual(decoded, input) {
		t.Fatalf("unexpected JSON output: got %+v want %+v", decoded, input)
	}
}

// TestWriteResultsJSONL verifies JSONL rendering emits one record per line.
func TestWriteResultsJSONL(t *testing.T) {
	var buffer bytes.Buffer
	input := []sentinel.ScanResult{
		{Target: "127.0.0.1", Port: 80, Open: true},
		{Target: "127.0.0.1", Port: 81, Open: false, Error: "dial timeout"},
	}

	if err := writeResults(&buffer, input, outputJSONL); err != nil {
		t.Fatalf("writeResults returned error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(buffer.String()), "\n")
	if len(lines) != len(input) {
		t.Fatalf("unexpected JSONL line count: got %d want %d", len(lines), len(input))
	}

	for i, line := range lines {
		var decoded sentinel.ScanResult
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("failed to decode JSONL line %d: %v", i, err)
		}
		if !reflect.DeepEqual(decoded, input[i]) {
			t.Fatalf("unexpected JSONL entry %d: got %+v want %+v", i, decoded, input[i])
		}
	}
}
