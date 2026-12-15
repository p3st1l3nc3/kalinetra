package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

const testAWSKey = "AKIAQ7W3E9R1T5Y2U4I8"

func startForTest() time.Time {
	return time.Now().Add(-time.Minute)
}

func newTestLimiter() *rate.Limiter {
	return rate.NewLimiter(rate.Inf, 1)
}

func TestIsValidDomain(t *testing.T) {
	cases := []struct {
		domain string
		want   bool
	}{
		{"example.com", true},
		{"sub.example.com", true},
		{"a-b.example.co.uk", true},
		{"", false},
		{"-invalid.com", false},
		{"invalid-.com", false},
		{"192.168.1.1", false},
		{"example.com/path", false},
		{"EXAMPLE.com", true},
	}

	for _, tc := range cases {
		if got := isValidDomain(tc.domain); got != tc.want {
			t.Errorf("isValidDomain(%q) = %v, want %v", tc.domain, got, tc.want)
		}
	}
}

func TestIsValidURL(t *testing.T) {
	cases := []struct {
		rawURL string
		want   bool
	}{
		{"https://example.com/page", true},
		{"http://example.com", true},
		{"ftp://example.com", false},
		{"example.com", false},
		{"https://localhost/admin", false},
		{"https://127.0.0.1/admin", false},
		{"https://10.0.0.5/admin", false},
		{"https://192.168.1.1/admin", false},
		{"https://172.31.255.1/admin", false},
		{"https://172.32.0.1/admin", true},
		{"https://169.254.169.254/latest/meta-data", false},
		{"https://100.64.0.1/admin", false},
		{"https://[::1]/admin", false},
		{"https://[fd00::1]/admin", false},
		{"https://metadata.google.internal/", true},
	}

	for _, tc := range cases {
		if got := isValidURL(tc.rawURL); got != tc.want {
			t.Errorf("isValidURL(%q) = %v, want %v", tc.rawURL, got, tc.want)
		}
	}
}

func TestIsInScope(t *testing.T) {
	cases := []struct {
		rawURL string
		domain string
		want   bool
	}{
		{"https://example.com/page", "example.com", true},
		{"https://sub.example.com/page", "example.com", true},
		{"https://deep.sub.example.com", "example.com", true},
		{"https://notexample.com/page", "example.com", false},
		{"https://example.com.evil.io/page", "example.com", false},
		{"https://other.org/page", "example.com", false},
	}

	for _, tc := range cases {
		if got := isInScope(tc.rawURL, tc.domain); got != tc.want {
			t.Errorf("isInScope(%q, %q) = %v, want %v", tc.rawURL, tc.domain, got, tc.want)
		}
	}
}

func TestIsJuicyURL(t *testing.T) {
	if !isJuicyURL("https://example.com/admin/login") {
		t.Error("expected admin/login URL to be juicy")
	}
	if !isJuicyURL("https://example.com/.env") {
		t.Error("expected .env URL to be juicy")
	}
	if isJuicyURL("https://example.com/static/logo.png") {
		t.Error("expected static asset URL to not be juicy")
	}
}

func TestSanitizeFilenameUnique(t *testing.T) {
	a := sanitizeFilename("https://example.com/js/app.js?v=1")
	b := sanitizeFilename("https://example.com/js/app.js?v=2")

	if a == b {
		t.Errorf("distinct URLs must not collide: %q == %q", a, b)
	}

	if strings.Contains(a, "/") || strings.Contains(a, ":") {
		t.Errorf("filename contains invalid characters: %q", a)
	}

	if len(a) > 255 {
		t.Errorf("filename too long: %d", len(a))
	}
}

func TestSanitizeFilenameLongURL(t *testing.T) {
	long := "https://example.com/" + strings.Repeat("a", 500) + "/script.js"
	name := sanitizeFilename(long)
	if len(name) > 255 {
		t.Errorf("filename too long: %d", len(name))
	}
}

func TestShannonEntropy(t *testing.T) {
	if got := shannonEntropy(""); got != 0 {
		t.Errorf("entropy of empty string = %v, want 0", got)
	}

	low := shannonEntropy("aaaaaaaaaaaa")
	high := shannonEntropy("aB3xK9mQ2pZ7")

	if low >= high {
		t.Errorf("entropy of uniform string (%v) should be below mixed string (%v)", low, high)
	}

	if high < 3.0 {
		t.Errorf("mixed string entropy = %v, want >= 3.0", high)
	}
}

func TestFindSecretsRealMatches(t *testing.T) {
	// The fake SendGrid key is assembled at runtime so push protection does
	// not mistake this test vector for a real credential.
	sendgridKey := "SG." + strings.Repeat("a", 22) + "." + strings.Repeat("A", 43)
	content := fmt.Sprintf(`
		var config = {
			awsKey: "AKIAQ7W3E9R1T5Y2U4I8",
			github: "ghp_A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8",
			jwt: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
			sendgrid: %q,
			openai: "sk-proj-A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4Y5Z6",
		};
	`, sendgridKey)
	secrets := findSecrets(content)
	found := map[string]bool{}
	for _, s := range secrets {
		found[s.Type] = true
	}

	for _, want := range []string{"AWS Access Key", "GitHub Token", "JWT Token", "SendGrid API", "OpenAI Key"} {
		if !found[want] {
			t.Errorf("expected %s to be detected, got %v", want, found)
		}
	}
}

func TestFindSecretsWebhookPatterns(t *testing.T) {
	// Fake webhook URLs are assembled at runtime so push protection does not
	// mistake these test vectors for real credentials.
	slackWebhook := "https://hooks.slack.com/services/" +
		"T024BE7LD/B024BE7M7/" + strings.Repeat("a1b2c3d4", 3)
	discordWebhook := "https://discord.com/api/webhooks/9876543210987654321/" +
		"Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2Yz3Ab4Cd5Ef6Gh7Ij8Kl9Mn0"
	content := fmt.Sprintf(`
		webhooks: {
			slack: %q,
			discord: %q,
			mongo: "mongodb+srv://admin:hunter2@cluster0.abc12.mongodb.net/db",
			redis: "redis://default:sup3rs3cret@cache.internal.prod:6379/0",
		}
	`, slackWebhook, discordWebhook)
	secrets := findSecrets(content)
	found := map[string]bool{}
	for _, s := range secrets {
		found[s.Type] = true
	}

	for _, want := range []string{"Slack Webhook", "Discord Webhook", "MongoDB URI", "Redis URL"} {
		if !found[want] {
			t.Errorf("expected %s to be detected, got %v", want, found)
		}
	}
}

func TestFindSecretsFalsePositivesFiltered(t *testing.T) {
	content := `key: "AKIA00000000000000000testexample"`
	if secrets := findSecrets(content); len(secrets) != 0 {
		t.Errorf("expected placeholder AWS key to be filtered, got %v", secrets)
	}
}

func TestValidateConfig(t *testing.T) {
	base := &Config{Domain: "example.com", Threads: 50, Timeout: 30, RateLimit: 5, RetryMax: 3, CrawlDepth: 3, MaxFileSize: 50}
	if err := validateConfig(base); err != nil {
		t.Errorf("expected valid config, got %v", err)
	}

	overThread := *base
	overThread.Threads = 501
	if err := validateConfig(&overThread); err == nil {
		t.Error("expected 501 threads to be rejected")
	}

	badDomain := *base
	badDomain.Domain = "not a domain"
	if err := validateConfig(&badDomain); err == nil {
		t.Error("expected invalid domain to be rejected")
	}

	badDepth := *base
	badDepth.CrawlDepth = 0
	if err := validateConfig(&badDepth); err == nil {
		t.Error("expected crawl-depth 0 to be rejected")
	}
}

func TestWriteSecretReportsConcurrent(t *testing.T) {
	dir := t.TempDir()
	config = &Config{OutputDir: dir}
	if err := ensureDirs(dir); err != nil {
		t.Fatal(err)
	}

	var errCh = make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			errCh <- writeSecretReports("https://example.com/app.js", []Secret{
				{Type: "Test", Value: "deadbeefdeadbeef"},
			})
		}()
	}
	for i := 0; i < 8; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent write failed: %v", err)
		}
	}

	data, err := os.ReadFile(filepath.Join(dir, "report", "secrets.txt"))
	if err != nil {
		t.Fatalf("failed to read secrets report: %v", err)
	}
	if got := strings.Count(string(data), "https://example.com/app.js"); got != 8 {
		t.Errorf("expected 8 records in report, got %d", got)
	}

	jsonData, err := os.ReadFile(filepath.Join(dir, "report", "secrets.json"))
	if err != nil {
		t.Fatalf("failed to read JSON secrets report: %v", err)
	}
	if got := strings.Count(string(jsonData), "\"type\":\"Test\""); got != 8 {
		t.Errorf("expected 8 JSON records, got %d", got)
	}
}

func TestGenerateReportOutputs(t *testing.T) {
	dir := t.TempDir()
	config = &Config{
		OutputDir:   dir,
		Domain:      "example.com",
		Threads:     50,
		Timeout:     30,
		RateLimit:   5,
		RetryMax:    3,
		CrawlDepth:  4,
		MaxFileSize: 50,
	}
	if err := ensureDirs(dir); err != nil {
		t.Fatal(err)
	}
	stats = &Statistics{StartTime: startForTest()}

	if err := generateReport(); err != nil {
		t.Fatalf("generateReport failed: %v", err)
	}

	for _, name := range []string{"summary.txt", "summary.json"} {
		if _, err := os.Stat(filepath.Join(dir, "report", name)); err != nil {
			t.Errorf("expected %s to exist: %v", name, err)
		}
	}

	data, err := os.ReadFile(filepath.Join(dir, "report", "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"crawl_depth": 4`) {
		t.Error("expected crawl_depth in JSON report")
	}
	if !strings.Contains(string(data), `"version": "2.0.0"`) {
		t.Error("expected version in JSON report")
	}
}

func TestAnalyzeJSSkipsNonJS(t *testing.T) {
	dir := t.TempDir()
	config = &Config{OutputDir: dir, Timeout: 5, MaxFileSize: 1, UserAgent: "test"}
	limiter = newTestLimiter()

	if err := analyzeJS("https://example.com/static/logo.png"); err != nil {
		t.Errorf("expected non-JS URL to be skipped without error, got %v", err)
	}
}

func TestAnalyzeJSFetchesAndDetects(t *testing.T) {
	var gotRequests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRequests++
		if gotRequests > 1 {
			t.Errorf("unexpected extra request")
		}
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`var k="AKIAQ7W3E9R1T5Y2U4I8";`))
	}))
	defer server.Close()

	dir := t.TempDir()
	config = &Config{OutputDir: dir, Timeout: 5, MaxFileSize: 1, UserAgent: "test"}
	if err := ensureDirs(dir); err != nil {
		t.Fatal(err)
	}
	limiter = newTestLimiter()

	if err := analyzeJS(server.URL + "/app.js"); err != nil {
		t.Fatalf("analyzeJS failed: %v", err)
	}

	if stats.FilesDownloaded != 1 {
		t.Errorf("expected 1 download, got %d", stats.FilesDownloaded)
	}
	if stats.SecretsFound != 1 {
		t.Errorf("expected 1 secret, got %d", stats.SecretsFound)
	}

	data, err := os.ReadFile(filepath.Join(dir, "report", "secrets.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "AWS Access Key") {
		t.Error("expected AWS Access Key in secrets report")
	}
}

func TestPrivateHostPatterns(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"localhost", true},
		{"api.localhost", true},
		{"0.0.0.0", true},
		{"10.1.2.3", true},
		{"172.20.1.1", true},
		{"172.15.1.1", false},
		{"192.169.1.1", false},
		{"example.com", false},
		{"2001:4860:4860::8888", false},
	}

	for _, tc := range cases {
		if got := isPrivateHost(tc.host); got != tc.want {
			t.Errorf("isPrivateHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}
