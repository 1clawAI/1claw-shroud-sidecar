package main

import (
	"testing"
	"time"
)

// A runtime set to never idle out (idle_timeout_secs 0) logged "idle timeout:
// 30m0s" at start (CRM, 11-30), because the vault never passed the setting.
func TestDescribeIdleTimeout(t *testing.T) {
	if got := describeIdleTimeout(0); got != "never" {
		t.Fatalf("0: got %q, want never", got)
	}
	if got := describeIdleTimeout(30 * time.Minute); got != "30m0s" {
		t.Fatalf("30m: got %q", got)
	}
}
