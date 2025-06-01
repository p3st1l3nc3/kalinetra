package main

import (
	"testing"
)

func TestVersion(t *testing.T) {
	if version != "1.2.0" {
		t.Errorf("Expected version 1.2.0, got %s", version)
	}
}

func TestAuthor(t *testing.T) {
	if author != "s13nd3r" {
		t.Errorf("Expected author s13nd3r, got %s", author)
	}
}

func TestValidDomain(t *testing.T) {
	tests := []struct {
		domain string
		valid  bool
	}{
		{"example.com", true},
		{"sub.example.com", true},
		{"test-domain.co.uk", true},
		{"", false},
		{"invalid..domain", false},
		{"localhost", true},
		{"192.168.1.1", false}, // IP addresses should be invalid for domain validation
	}

	for _, test := range tests {
		result := isValidDomain(test.domain)
		if result != test.valid {
			t.Errorf("Domain %s: expected %v, got %v", test.domain, test.valid, result)
		}
	}
}

func TestValidURL(t *testing.T) {
	tests := []struct {
		url   string
		valid bool
	}{
		{"https://example.com", true},
		{"http://example.com", true},
		{"https://localhost", false}, // Should be blocked
		{"https://127.0.0.1", false}, // Should be blocked
		{"https://192.168.1.1", false}, // Should be blocked
		{"ftp://example.com", false}, // Not HTTP/HTTPS
		{"", false},
	}

	for _, test := range tests {
		result := isValidURL(test.url)
		if result != test.valid {
			t.Errorf("URL %s: expected %v, got %v", test.url, test.valid, result)
		}
	}
}

func TestJuicyURL(t *testing.T) {
	tests := []struct {
		url   string
		juicy bool
	}{
		{"https://example.com/admin", true},
		{"https://example.com/login.php", true},
		{"https://example.com/config.json", true},
		{"https://example.com/.env", true},
		{"https://example.com/api/users", true},
		{"https://example.com/index.html", false},
		{"https://example.com/about", false},
	}

	for _, test := range tests {
		result := isJuicyURL(test.url)
		if result != test.juicy {
			t.Errorf("URL %s: expected juicy=%v, got %v", test.url, test.juicy, result)
		}
	}
}

func TestSanitizeFilename(t *testing.T) {
	tests := []struct {
		url      string
		expected string
	}{
		{"https://example.com/test.js", "example.com_test.js"},
		{"https://example.com/path/file.json", "example.com_path_file.json"},
		{"https://example.com/file", "example.com_file.txt"},
	}

	for _, test := range tests {
		result := sanitizeFilename(test.url)
		if result != test.expected {
			t.Errorf("URL %s: expected %s, got %s", test.url, test.expected, result)
		}
	}
}

func TestFindSecrets(t *testing.T) {
	content := `
		var apiKey = "AKIAQWERTYUIOPASDFGH";
		const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
		var secret = "stripe_test_abcdefghijklmnopqrstuvwxyz";
		var awsKey = "AKIAQWERTYUIOPASDFGH";
	`

	secrets := findSecrets(content)
	
	if len(secrets) == 0 {
		t.Error("Expected to find secrets, but found none")
		return
	}

	// Check for specific secret types
	foundAWS := false
	foundJWT := false
	for _, secret := range secrets {
		t.Logf("Found secret: %s = %s", secret.Type, secret.Value)
		if secret.Type == "AWS Access Key" {
			foundAWS = true
		}
		if secret.Type == "JWT Token" {
			foundJWT = true
		}
	}

	if !foundAWS {
		t.Error("Expected to find AWS Access Key")
	}
	if !foundJWT {
		t.Error("Expected to find JWT Token")
	}
}

func TestValidSecret(t *testing.T) {
	tests := []struct {
		value      string
		secretType string
		valid      bool
	}{
		{"AKIAIOSFODNN7EXAMPLE", "AWS Access Key", false}, // Contains "example"
		{"AKIAQWERTYUIOPASDFGH", "AWS Access Key", true},
		{"example_key_here", "AWS Access Key", false}, // False positive
		{"test_api_key", "API Key Generic", false}, // Too short and contains "test"
		{"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "JWT Token", true},
		{"invalid.jwt", "JWT Token", false},
		{"stripe_test_abcdefghijklmnopqrstuvwxyz12", "Stripe Key", false}, // Contains "test"
	}

	for _, test := range tests {
		result := isValidSecret(test.value, test.secretType)
		if result != test.valid {
			t.Errorf("Secret %s (%s): expected %v, got %v", test.value, test.secretType, test.valid, result)
		}
	}
}

func BenchmarkFindSecrets(b *testing.B) {
	content := `
		var apiKey = "AKIAIOSFODNN7EXAMPLE";
		const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
		var secret = "stripe_test_abcdefghijklmnopqrstuvwxyz12";
		// More content to make it realistic
	` + string(make([]byte, 10000)) // Add some bulk

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		findSecrets(content)
	}
}

func BenchmarkIsJuicyURL(b *testing.B) {
	urls := []string{
		"https://example.com/admin",
		"https://example.com/login.php",
		"https://example.com/config.json",
		"https://example.com/index.html",
		"https://example.com/about",
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, url := range urls {
			isJuicyURL(url)
		}
	}
}