package main

import (
	"testing"
	"github.com/fatih/color"
	"golang.org/x/time/rate"
)

// TestColorOutput tests that color package works
func TestColorOutput(t *testing.T) {
	// Test that color functions don't panic
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("Color function panicked: %v", r)
		}
	}()
	
	color.Red("Test red output")
	color.Green("Test green output")
	color.Blue("Test blue output")
}

// TestRateLimiter tests that rate limiter works
func TestRateLimiter(t *testing.T) {
	limiter := rate.NewLimiter(rate.Limit(5), 5)
	
	if limiter == nil {
		t.Error("Failed to create rate limiter")
	}
	
	// Test that we can wait for a token
	if !limiter.Allow() {
		t.Error("Rate limiter should allow first request")
	}
}

// TestVersion tests that version constant is defined
func TestVersion(t *testing.T) {
	if Version == "" {
		t.Error("Version constant should not be empty")
	}
	
	if Version != "1.2.0" {
		t.Errorf("Expected version 1.2.0, got %s", Version)
	}
}

// TestAuthor tests that author constant is defined
func TestAuthor(t *testing.T) {
	if Author == "" {
		t.Error("Author constant should not be empty")
	}
	
	if Author != "S13ND3R" {
		t.Errorf("Expected author S13ND3R, got %s", Author)
	}
}