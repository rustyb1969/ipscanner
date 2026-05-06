package main

import (
	"reflect"
	"testing"
)

// TestParseTargetsValid verifies that target parsing trims and filters entries.
func TestParseTargetsValid(t *testing.T) {
	targets, err := parseTargets(" 127.0.0.1, example.com , ,localhost ")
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
