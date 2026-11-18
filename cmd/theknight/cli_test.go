package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestScanCmd_ValidatesFlagsBeforeAWS(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "invalid output format",
			args:    []string{"scan", "--output", "xml"},
			wantErr: "unknown output format",
		},
		{
			name:    "invalid severity",
			args:    []string{"scan", "--severity", "urgent"},
			wantErr: "unknown severity",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := newRootCmd()
			var stdout, stderr bytes.Buffer
			root.SetOut(&stdout)
			root.SetErr(&stderr)
			root.SetArgs(tt.args)

			err := root.Execute()
			if err == nil {
				t.Fatalf("Execute(%v) = nil, want error containing %q", tt.args, tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Execute(%v) error = %q, want substring %q", tt.args, err.Error(), tt.wantErr)
			}
		})
	}
}

func TestRemediateCmd_ValidatesFlagsBeforeAWS(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "create-pr without repo",
			args:    []string{"remediate", "--create-pr"},
			wantErr: "--repo is required",
		},
		{
			name:    "create-pr malformed repo",
			args:    []string{"remediate", "--create-pr", "--repo", "noslash"},
			wantErr: "owner/name format",
		},
		{
			name:    "create-pr missing token",
			args:    []string{"remediate", "--create-pr", "--repo", "owner/name"},
			wantErr: "GITHUB_TOKEN",
		},
		{
			name:    "invalid severity",
			args:    []string{"remediate", "--severity", "bogus"},
			wantErr: "unknown severity",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := newRootCmd()
			var stdout, stderr bytes.Buffer
			root.SetOut(&stdout)
			root.SetErr(&stderr)
			root.SetArgs(tt.args)

			err := root.Execute()
			if err == nil {
				t.Fatalf("Execute(%v) = nil, want error containing %q", tt.args, tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Execute(%v) error = %q, want substring %q", tt.args, err.Error(), tt.wantErr)
			}
		})
	}
}

func TestParseRepo(t *testing.T) {
	owner, repo, err := parseRepo("Yeagerist0/theknight")
	if err != nil {
		t.Fatalf("parseRepo() unexpected error: %v", err)
	}
	if owner != "Yeagerist0" || repo != "theknight" {
		t.Fatalf("parseRepo() = (%q, %q), want (Yeagerist0, theknight)", owner, repo)
	}

	for _, bad := range []string{"", "owner", "owner/", "/repo", "a/b/c", "owner /repo"} {
		if _, _, err := parseRepo(bad); err == nil {
			t.Errorf("parseRepo(%q) = nil, want error", bad)
		}
	}
}
