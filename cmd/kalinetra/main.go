package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fatih/color"
	"golang.org/x/time/rate"
)

const (
	version = "1.2.0"
	author  = "s13nd3r"
)

// printBanner displays the ASCII art banner with tool information
func printBanner() {
	banner := `
██╗  ██╗ █████╗ ██╗     ██╗███╗   ██╗███████╗████████╗██████╗  █████╗ 
██║ ██╔╝██╔══██╗██║     ██║████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██╔══██╗
█████╔╝ ███████║██║     ██║██╔██╗ ██║█████╗     ██║   ██████╔╝███████║
██╔═██╗ ██╔══██║██║     ██║██║╚██╗██║██╔══╝     ██║   ██╔══██╗██╔══██║
██║  ██╗██║  ██║███████╗██║██║ ╚████║███████╗   ██║   ██║  ██║██║  ██║
╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝
`
	
	// Print banner with gradient colors
	fmt.Print(color.New(color.FgHiCyan, color.Bold).Sprint(banner))
	
	// Tool information with styling
	fmt.Printf("%s %s\n", 
		color.New(color.FgHiWhite, color.Bold).Sprint("Advanced Automated Reconnaissance Tool"),
		color.New(color.FgHiBlack).Sprint("v" + version))
	
	fmt.Printf("%s %s\n", 
		color.New(color.FgHiYellow).Sprint("Author:"), 
		color.New(color.FgHiWhite).Sprint(author))
	
	fmt.Printf("%s %s\n\n", 
		color.New(color.FgHiMagenta).Sprint("GitHub:"), 
		color.New(color.FgHiBlue).Sprint("https://github.com/S13ND3R/kalinetra"))
}

// printPhaseHeader displays a styled header for each reconnaissance phase
func printPhaseHeader(phase string, description string) {
	fmt.Printf("\n%s\n", color.New(color.FgHiBlack).Sprint(strings.Repeat("═", 80)))
	fmt.Printf("%s %s\n", 
		color.New(color.FgHiYellow, color.Bold).Sprint("PHASE:"),
		color.New(color.FgHiWhite, color.Bold).Sprint(phase))
	fmt.Printf("%s %s\n", 
		color.New(color.FgHiCyan).Sprint("Description:"),
		color.New(color.FgWhite).Sprint(description))
	fmt.Printf("%s\n", color.New(color.FgHiBlack).Sprint(strings.Repeat("═", 80)))
}

// printSuccess displays a success message with styling
func printSuccess(message string) {
	fmt.Printf("%s %s\n", 
		color.New(color.FgHiGreen, color.Bold).Sprint("✓"),
		color.New(color.FgHiWhite).Sprint(message))
}

// printError displays an error message with styling
func printError(message string) {
	fmt.Printf("%s %s\n", 
		color.New(color.FgHiRed, color.Bold).Sprint("✗"),
		color.New(color.FgHiWhite).Sprint(message))
}

// printWarning displays a warning message with styling
func printWarning(message string) {
	fmt.Printf("%s %s\n", 
		color.New(color.FgHiYellow, color.Bold).Sprint("⚠"),
		color.New(color.FgHiWhite).Sprint(message))
}

// printCompletionSummary displays a final summary with results
func printCompletionSummary() {
	fmt.Printf("\n%s\n", color.New(color.FgHiBlack).Sprint(strings.Repeat("═", 80)))
	fmt.Printf("%s\n", color.New(color.FgHiGreen, color.Bold).Sprint("🎉 RECONNAISSANCE COMPLETED SUCCESSFULLY"))
	fmt.Printf("%s\n", color.New(color.FgHiBlack).Sprint(strings.Repeat("═", 80)))
	
	// Show output directory
	fmt.Printf("\n%s\n", color.New(color.FgHiYellow, color.Bold).Sprint("📁 OUTPUT DIRECTORY"))
	fmt.Printf("  %s %s\n", 
		color.New(color.FgHiCyan).Sprint("Location:"),
		color.New(color.FgHiWhite).Sprint(config.OutputDir))
	
	// Show key files
	fmt.Printf("\n%s\n", color.New(color.FgHiYellow, color.Bold).Sprint("📄 KEY FILES"))
	keyFiles := [][]string{
		{"Summary Report:", filepath.Join(config.OutputDir, "report", "summary.txt")},
		{"Live Hosts:", filepath.Join(config.OutputDir, "temp", "live_hosts.txt")},
		{"All URLs:", filepath.Join(config.OutputDir, "temp", "all_urls.txt")},
		{"Juicy URLs:", filepath.Join(config.OutputDir, "temp", "juicy_urls.txt")},
		{"Secrets Found:", filepath.Join(config.OutputDir, "temp", "secrets.txt")},
		{"Log File:", config.LogFile},
	}
	
	for _, file := range keyFiles {
		if _, err := os.Stat(file[1]); err == nil {
			fmt.Printf("  %s %s\n", 
				color.New(color.FgHiCyan).Sprint(file[0]),
				color.New(color.FgHiWhite).Sprint(file[1]))
		}
	}
	
	fmt.Printf("\n%s\n", color.New(color.FgHiYellow, color.Bold).Sprint("💡 NEXT STEPS"))
	fmt.Printf("  %s Review the summary report for detailed findings\n", color.New(color.FgHiGreen).Sprint("•"))
	fmt.Printf("  %s Analyze discovered secrets and sensitive information\n", color.New(color.FgHiGreen).Sprint("•"))
	fmt.Printf("  %s Investigate juicy URLs for potential vulnerabilities\n", color.New(color.FgHiGreen).Sprint("•"))
	fmt.Printf("  %s Use discovered subdomains for further enumeration\n", color.New(color.FgHiGreen).Sprint("•"))
	
	fmt.Printf("\n%s\n", color.New(color.FgHiBlack).Sprint(strings.Repeat("═", 80)))
	fmt.Printf("%s %s\n", 
		color.New(color.FgHiMagenta).Sprint("Thank you for using Kalinetra!"),
		color.New(color.FgHiBlue).Sprint("Happy hunting! 🔍"))
	fmt.Printf("%s\n\n", color.New(color.FgHiBlack).Sprint(strings.Repeat("═", 80)))
}

// Configuration holds all runtime configuration
type Config struct {
	Domain         string
	OutputDir      string
	Threads        int
	Timeout        int
	RateLimit      int
	RetryMax       int
	JuicyMode      bool
	AnalyzeAll     bool
	SkipDownload   bool
	MaxFileSize    int
	Insecure       bool
	FollowRedirect bool
	UserAgent      string
	Verbose        bool
	LogFile        string
	KeepTemp       bool
	Clean          bool
	ConfigFile     string
}

// Statistics holds execution statistics
type Statistics struct {
	StartTime       time.Time
	EndTime         time.Time
	SubdomainsFound int
	LiveHosts       int
	URLsCrawled     int
	FilesDownloaded int
	SecretsFound    int
	Errors          int
	mu              sync.Mutex
}

// Global variables
var (
	config *Config
	stats  *Statistics
	logger *log.Logger
	
	// Color functions
	red    = color.New(color.FgRed).SprintFunc()
	green  = color.New(color.FgGreen).SprintFunc()
	blue   = color.New(color.FgBlue).SprintFunc()
	yellow = color.New(color.FgYellow).SprintFunc()
	cyan   = color.New(color.FgCyan).SprintFunc()
	
	// Rate limiter
	limiter *rate.Limiter
	
	// Context for graceful shutdown
	ctx    context.Context
	cancel context.CancelFunc
)

// Enhanced secret patterns for modern applications
var secretPatterns = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"AWS Access Key", regexp.MustCompile(`AKIA[0-9A-Z]{16,}`)},
	{"AWS Secret Key", regexp.MustCompile(`[0-9a-zA-Z/+]{40}`)},
	{"GitHub Token", regexp.MustCompile(`ghp_[0-9a-zA-Z]{36}`)},
	{"GitHub OAuth", regexp.MustCompile(`gho_[0-9a-zA-Z]{36}`)},
	{"GitHub App", regexp.MustCompile(`(ghu|ghs)_[0-9a-zA-Z]{36}`)},
	{"Google API Key", regexp.MustCompile(`AIza[0-9A-Za-z\\-_]{35}`)},
	{"Google OAuth", regexp.MustCompile(`[0-9]+-[0-9A-Za-z_]{32}\\.apps\\.googleusercontent\\.com`)},
	{"Slack Token", regexp.MustCompile(`xox[baprs]-([0-9a-zA-Z]{10,48})?`)},
	{"Slack Webhook", regexp.MustCompile(`https://hooks\\.slack\\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}`)},
	{"Discord Webhook", regexp.MustCompile(`https://discord(app)?\\.com/api/webhooks/[0-9]{18}/[a-zA-Z0-9\\-_]{68}`)},
	{"JWT Token", regexp.MustCompile(`eyJ[A-Za-z0-9_/+\-]{10,}\.[A-Za-z0-9_/+\-]{10,}\.[A-Za-z0-9_/+\-]{10,}`)},
	{"API Key Generic", regexp.MustCompile(`[aA][pP][iI][_]?[kK][eE][yY].*['|\"][0-9a-zA-Z]{32,45}['|\"]`)},
	{"Database URL", regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\\s]*`)},
	{"Private Key", regexp.MustCompile(`-----BEGIN [A-Z ]+PRIVATE KEY-----`)},
	{"Azure Client Secret", regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)},
	{"Stripe Key", regexp.MustCompile(`sk_live_[0-9a-zA-Z]{24}`)},
	{"Mailgun API", regexp.MustCompile(`key-[0-9a-zA-Z]{32}`)},
	{"Twilio Auth", regexp.MustCompile(`SK[0-9a-fA-F]{32}`)},
	{"SendGrid API", regexp.MustCompile(`SG\\.[0-9A-Za-z\\-_]{22}\\.[0-9A-Za-z\\-_]{43}`)},
	{"MongoDB URI", regexp.MustCompile(`mongodb://[^\\s]*`)},
	{"Redis URL", regexp.MustCompile(`redis://[^\\s]*`)},
	{"Docker Config", regexp.MustCompile(`"auth":\\s*"[A-Za-z0-9+/=]+"`)},
	{"Kubernetes Secret", regexp.MustCompile(`[a-zA-Z0-9+/]{40,}={0,2}`)},
}

// Juicy URL patterns for high-value endpoints
var juicyPatterns = []string{
	"admin", "administrator", "login", "signin", "auth", "authentication",
	"config", "configuration", "settings", "setup", "install", "installation",
	"database", "db", "sql", "mysql", "postgres", "mongodb", "redis",
	"backup", "dump", "export", "import", "migrate", "migration",
	"api", "swagger", "graphql", "rest", "endpoint", "service",
	"debug", "test", "dev", "development", "staging", "prod", "production",
	"secret", "key", "token", "password", "credential", "cert", "certificate",
	"upload", "download", "file", "document", "attachment", "media",
	"user", "users", "account", "accounts", "profile", "profiles",
	"dashboard", "panel", "console", "management", "control",
	".env", ".config", ".ini", ".conf", ".yaml", ".yml", ".json", ".xml",
	"phpinfo", "info.php", "status", "health", "metrics", "monitoring",
	"git", ".git", "svn", ".svn", "bzr", ".bzr", "hg", ".hg",
	"jenkins", "gitlab", "github", "bitbucket", "jira", "confluence",
	"docker", "kubernetes", "k8s", "helm", "terraform", "ansible",
}

func init() {
	// Initialize statistics
	stats = &Statistics{
		StartTime: time.Now(),
	}
	
	// Setup context for graceful shutdown
	ctx, cancel = context.WithCancel(context.Background())
	
	// Handle interrupt signals
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-c
		logMessage("INFO", "Received interrupt signal, shutting down gracefully...")
		cancel()
		cleanTemp()
		os.Exit(0)
	}()
}

func main() {
	config = parseFlags()
	
	if err := validateConfig(config); err != nil {
		fmt.Fprintf(os.Stderr, "%s Configuration error: %v\n", red("✗"), err)
		os.Exit(1)
	}
	
	// Show banner when tool starts
	printBanner()
	
	if err := setupLogging(config.LogFile); err != nil {
		fmt.Fprintf(os.Stderr, "%s Failed to setup logging: %v\n", red("✗"), err)
		os.Exit(1)
	}
	
	// Setup rate limiter
	limiter = rate.NewLimiter(rate.Limit(config.RateLimit), config.RateLimit)
	
	// Show configuration summary with styling
	fmt.Printf("%s\n", color.New(color.FgHiBlack).Sprint(strings.Repeat("─", 80)))
	fmt.Printf("%s\n", color.New(color.FgHiYellow, color.Bold).Sprint("CONFIGURATION"))
	fmt.Printf("  %s %s\n", color.New(color.FgHiCyan).Sprint("Target Domain:"), color.New(color.FgHiWhite).Sprint(config.Domain))
	fmt.Printf("  %s %s\n", color.New(color.FgHiCyan).Sprint("Output Directory:"), color.New(color.FgHiWhite).Sprint(config.OutputDir))
	fmt.Printf("  %s %d\n", color.New(color.FgHiCyan).Sprint("Threads:"), config.Threads)
	fmt.Printf("  %s %d/sec\n", color.New(color.FgHiCyan).Sprint("Rate Limit:"), config.RateLimit)
	fmt.Printf("  %s %ds\n", color.New(color.FgHiCyan).Sprint("Timeout:"), config.Timeout)
	if config.JuicyMode {
		fmt.Printf("  %s %s\n", color.New(color.FgHiCyan).Sprint("Mode:"), color.New(color.FgHiMagenta).Sprint("Juicy Mode Enabled"))
	}
	if config.Verbose {
		fmt.Printf("  %s %s\n", color.New(color.FgHiCyan).Sprint("Logging:"), color.New(color.FgHiGreen).Sprint("Verbose"))
	}
	fmt.Printf("%s\n\n", color.New(color.FgHiBlack).Sprint(strings.Repeat("─", 80)))
	
	logMessage("INFO", fmt.Sprintf("Starting Kalinetra v%s by %s", version, author))
	logMessage("INFO", fmt.Sprintf("Target domain: %s", config.Domain))
	logMessage("INFO", fmt.Sprintf("Output directory: %s", config.OutputDir))
	
	// Create output directories
	if err := ensureDirs(config.OutputDir); err != nil {
		logMessage("ERROR", fmt.Sprintf("Failed to create directories: %v", err))
		os.Exit(1)
	}
	
	// Clean output directories if requested
	if config.Clean {
		if err := cleanOutputDirs(config.OutputDir); err != nil {
			logMessage("WARN", fmt.Sprintf("Failed to clean output directories: %v", err))
		}
	}
	
	// Execute reconnaissance phases
	if err := executeReconnaissance(); err != nil {
		printError(fmt.Sprintf("Reconnaissance failed: %v", err))
		logMessage("ERROR", fmt.Sprintf("Reconnaissance failed: %v", err))
		os.Exit(1)
	}
	
	// Generate final report
	printPhaseHeader("FINAL REPORT", "Generating comprehensive summary report")
	if err := generateReport(); err != nil {
		printError(fmt.Sprintf("Failed to generate report: %v", err))
		logMessage("ERROR", fmt.Sprintf("Failed to generate report: %v", err))
		os.Exit(1)
	}
	printSuccess("Final report generated successfully")
	
	// Clean temporary files unless requested to keep
	if !config.KeepTemp {
		fmt.Printf("\n%s Cleaning temporary files...\n", color.New(color.FgHiBlue).Sprint("🧹"))
		cleanTemp()
		printSuccess("Temporary files cleaned")
	} else {
		printWarning("Temporary files preserved (--keep-temp enabled)")
	}
	
	// Show completion summary
	printCompletionSummary()
	
	stats.EndTime = time.Now()
	duration := stats.EndTime.Sub(stats.StartTime)
	
	fmt.Printf("\n%s Reconnaissance completed successfully!\n", green("✓"))
	fmt.Printf("Duration: %v\n", duration)
	fmt.Printf("Results saved to: %s\n", config.OutputDir)
	
	logMessage("INFO", fmt.Sprintf("Reconnaissance completed in %v", duration))
	logMessage("INFO", fmt.Sprintf("Statistics: Subdomains: %d, Live hosts: %d, URLs: %d, Files: %d, Secrets: %d",
		stats.SubdomainsFound, stats.LiveHosts, stats.URLsCrawled, stats.FilesDownloaded, stats.SecretsFound))
}

func parseFlags() *Config {
	config := &Config{}
	
	flag.StringVar(&config.OutputDir, "output", "output", "Output directory for results")
	flag.IntVar(&config.Threads, "threads", 50, "Number of threads for httpx and katana")
	flag.IntVar(&config.Timeout, "timeout", 30, "Timeout in seconds for HTTP requests and tools")
	flag.IntVar(&config.RateLimit, "rate-limit", 5, "HTTP requests per second")
	flag.IntVar(&config.RetryMax, "retry-max", 3, "Maximum HTTP request retries")
	flag.BoolVar(&config.JuicyMode, "juicy-mode", false, "Activate aggressive juicy filtering")
	flag.BoolVar(&config.AnalyzeAll, "analyze-all", false, "Analyze all URLs for secrets, not just juicy ones")
	flag.BoolVar(&config.SkipDownload, "skip-download", false, "Skip downloading files")
	flag.IntVar(&config.MaxFileSize, "max-file-size", 50, "Maximum file size to download in MB")
	flag.BoolVar(&config.Insecure, "insecure", false, "Skip SSL certificate verification")
	flag.BoolVar(&config.FollowRedirect, "follow-redirects", true, "Follow HTTP redirects")
	flag.StringVar(&config.UserAgent, "user-agent", fmt.Sprintf("Kalinetra/%s (Security Research Tool)", version), "Custom User-Agent string")
	flag.BoolVar(&config.Verbose, "verbose", false, "Enable verbose logging")
	flag.StringVar(&config.LogFile, "log-file", "output/logs/kalinetra.log", "Path to log file")
	flag.BoolVar(&config.KeepTemp, "keep-temp", false, "Keep temporary files after execution")
	flag.BoolVar(&config.Clean, "clean", true, "Clean output directories before starting")
	flag.StringVar(&config.ConfigFile, "config", "", "Configuration file path")
	
	var showHelp bool
	var showVersion bool
	flag.BoolVar(&showHelp, "help", false, "Show help and exit")
	flag.BoolVar(&showVersion, "version", false, "Show version and exit")
	
	flag.Parse()
	
	if showVersion {
		fmt.Printf("Kalinetra v%s by %s\n", version, author)
		os.Exit(0)
	}
	
	if showHelp {
		printHelp()
		os.Exit(0)
	}
	
	args := flag.Args()
	if len(args) != 1 {
		fmt.Fprintf(os.Stderr, "%s Error: Please provide exactly one domain\n", red("✗"))
		printHelp()
		os.Exit(1)
	}
	
	config.Domain = args[0]
	return config
}

func printHelp() {
	// Print banner first
	printBanner()
	
	// Separator
	fmt.Printf("%s\n", color.New(color.FgHiBlack).Sprint(strings.Repeat("─", 80)))
	
	// Usage section
	fmt.Printf("\n%s\n", color.New(color.FgHiYellow, color.Bold).Sprint("USAGE"))
	fmt.Printf("  %s %s [flags] <domain>\n\n", 
		color.New(color.FgHiWhite).Sprint(os.Args[0]),
		color.New(color.FgHiGreen).Sprint(""))
	
	// Flags section
	fmt.Printf("%s\n", color.New(color.FgHiYellow, color.Bold).Sprint("FLAGS"))
	flagsHelp := [][]string{
		{"-analyze-all", "Analyze all URLs for secrets, not just juicy ones"},
		{"-clean", "Clean output directories before starting (default true)"},
		{"-config string", "Configuration file path"},
		{"-follow-redirects", "Follow HTTP redirects (default true)"},
		{"-help", "Show help and exit"},
		{"-insecure", "Skip SSL certificate verification"},
		{"-juicy-mode", "Activate aggressive juicy filtering"},
		{"-keep-temp", "Keep temporary files after execution"},
		{"-log-file string", "Path to log file (default \"output/logs/kalinetra.log\")"},
		{"-max-file-size int", "Maximum file size to download in MB (default 50)"},
		{"-output string", "Output directory for results (default \"output\")"},
		{"-rate-limit int", "HTTP requests per second (default 5)"},
		{"-retry-max int", "Maximum HTTP request retries (default 3)"},
		{"-skip-download", "Skip downloading files"},
		{"-threads int", "Number of threads for httpx and katana (default 50)"},
		{"-timeout int", "Timeout in seconds for HTTP requests and tools (default 30)"},
		{"-user-agent string", "Custom User-Agent string"},
		{"-verbose", "Enable verbose logging"},
		{"-version", "Show version and exit"},
	}
	
	for _, flag := range flagsHelp {
		fmt.Printf("  %s\n        %s\n", 
			color.New(color.FgHiCyan).Sprint(flag[0]),
			color.New(color.FgWhite).Sprint(flag[1]))
	}
	
	// Examples section
	fmt.Printf("\n%s\n", color.New(color.FgHiYellow, color.Bold).Sprint("EXAMPLES"))
	examples := []string{
		fmt.Sprintf("%s -output results -threads 100 -juicy-mode example.com", os.Args[0]),
		fmt.Sprintf("%s -verbose -skip-download -timeout 60 example.com", os.Args[0]),
		fmt.Sprintf("%s -insecure -max-file-size 100 -rate-limit 10 example.com", os.Args[0]),
	}
	
	for _, example := range examples {
		fmt.Printf("  %s\n", color.New(color.FgHiGreen).Sprint(example))
	}
	
	// Important notes section
	fmt.Printf("\n%s\n", color.New(color.FgHiYellow, color.Bold).Sprint("IMPORTANT NOTES"))
	notes := []string{
		"Subfinder, HTTPX, Waybackurls, and Katana must be installed and in PATH",
		"Only scan targets you own or have explicit permission to test",
		"Use appropriate rate limits to avoid overwhelming target servers",
	}
	
	for _, note := range notes {
		fmt.Printf("  %s %s\n", 
			color.New(color.FgHiRed).Sprint("•"),
			color.New(color.FgWhite).Sprint(note))
	}
	
	fmt.Printf("\n%s\n", color.New(color.FgHiBlack).Sprint(strings.Repeat("─", 80)))
}

func validateConfig(cfg *Config) error {
	if cfg.Domain == "" {
		return fmt.Errorf("domain is required")
	}
	
	if !isValidDomain(cfg.Domain) {
		return fmt.Errorf("invalid domain format: %s", cfg.Domain)
	}
	
	if cfg.Threads < 1 || cfg.Threads > 200 {
		return fmt.Errorf("threads must be between 1 and 200")
	}
	
	if cfg.Timeout < 5 || cfg.Timeout > 300 {
		return fmt.Errorf("timeout must be between 5 and 300 seconds")
	}
	
	if cfg.RateLimit < 1 || cfg.RateLimit > 100 {
		return fmt.Errorf("rate-limit must be between 1 and 100")
	}
	
	if cfg.RetryMax < 1 || cfg.RetryMax > 10 {
		return fmt.Errorf("retry-max must be between 1 and 10")
	}
	
	if cfg.MaxFileSize < 1 || cfg.MaxFileSize > 1000 {
		return fmt.Errorf("max-file-size must be between 1 and 1000 MB")
	}
	
	return nil
}

func isValidDomain(domain string) bool {
	if domain == "" || len(domain) > 253 {
		return false
	}
	
	// Check for IP addresses (should not be valid domains)
	ipRegex := regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`)
	if ipRegex.MatchString(domain) {
		return false
	}
	
	domainRegex := regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$`)
	return domainRegex.MatchString(domain)
}

func setupLogging(logFile string) error {
	logDir := filepath.Dir(logFile)
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return fmt.Errorf("failed to create log directory: %w", err)
	}
	
	file, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		return fmt.Errorf("failed to open log file: %w", err)
	}
	
	logger = log.New(file, "", log.LstdFlags|log.Lshortfile)
	return nil
}

func logMessage(level, message string) {
	timestamp := time.Now().Format("2006-01-02 15:04:05")
	logEntry := fmt.Sprintf("[%s] %s", level, message)
	
	if logger != nil {
		logger.Println(logEntry)
	}
	
	if config.Verbose {
		var colorFunc func(...interface{}) string
		switch level {
		case "ERROR":
			colorFunc = red
		case "WARN":
			colorFunc = yellow
		case "INFO":
			colorFunc = green
		case "DEBUG":
			colorFunc = blue
		default:
			colorFunc = func(a ...interface{}) string { return fmt.Sprint(a...) }
		}
		fmt.Printf("[%s] %s\n", timestamp, colorFunc(logEntry))
	}
}

func ensureDirs(outputDir string) error {
	dirs := []string{
		filepath.Join(outputDir, "downloads"),
		filepath.Join(outputDir, "temp"),
		filepath.Join(outputDir, "report"),
		filepath.Join(outputDir, "logs"),
	}
	
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
		logMessage("DEBUG", fmt.Sprintf("Created directory: %s", dir))
	}
	
	return nil
}

func cleanOutputDirs(outputDir string) error {
	dirs := []string{
		filepath.Join(outputDir, "downloads"),
		filepath.Join(outputDir, "temp"),
		filepath.Join(outputDir, "report"),
	}
	
	for _, dir := range dirs {
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("failed to clean directory %s: %w", dir, err)
		}
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to recreate directory %s: %w", dir, err)
		}
	}
	
	return nil
}

func executeReconnaissance() error {
	logMessage("INFO", "Starting reconnaissance phases")
	
	// Phase 1: Subdomain enumeration
	printPhaseHeader("1/4 - Subdomain Enumeration", "Discovering subdomains using Subfinder")
	if err := runSubfinder(); err != nil {
		printError(fmt.Sprintf("Subfinder phase failed: %v", err))
		return fmt.Errorf("subfinder phase failed: %w", err)
	}
	printSuccess("Subdomain enumeration completed")
	
	// Phase 2: Live host detection
	printPhaseHeader("2/4 - Live Host Detection", "Identifying active hosts using HTTPX")
	if err := runHttpx(); err != nil {
		printError(fmt.Sprintf("HTTPX phase failed: %v", err))
		return fmt.Errorf("httpx phase failed: %w", err)
	}
	printSuccess("Live host detection completed")
	
	// Phase 3: URL crawling
	printPhaseHeader("3/4 - URL Discovery", "Crawling URLs using Waybackurls and Katana")
	if err := runCrawling(); err != nil {
		printError(fmt.Sprintf("Crawling phase failed: %v", err))
		return fmt.Errorf("crawling phase failed: %w", err)
	}
	printSuccess("URL discovery completed")
	
	// Phase 4: File analysis
	if !config.SkipDownload {
		printPhaseHeader("4/4 - File Analysis", "Downloading and analyzing files for secrets")
		if err := analyzeFiles(); err != nil {
			printError(fmt.Sprintf("File analysis phase failed: %v", err))
			return fmt.Errorf("file analysis phase failed: %w", err)
		}
		printSuccess("File analysis completed")
	} else {
		printPhaseHeader("4/4 - File Analysis", "Skipped (download disabled)")
		printWarning("File analysis skipped due to --skip-download flag")
	}
	
	return nil
}

func runSubfinder() error {
	logMessage("INFO", "Running subfinder for subdomain enumeration")
	
	outputFile := filepath.Join(config.OutputDir, "temp", "subdomains.txt")
	
	cmd := exec.CommandContext(ctx, "subfinder", "-d", config.Domain, "-o", outputFile, "-silent")
	
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("subfinder execution failed: %w", err)
	}
	
	// Count subdomains
	if content, err := os.ReadFile(outputFile); err == nil {
		lines := strings.Split(strings.TrimSpace(string(content)), "\n")
		if len(lines) > 0 && lines[0] != "" {
			stats.mu.Lock()
			stats.SubdomainsFound = len(lines)
			stats.mu.Unlock()
		}
	}
	
	logMessage("INFO", fmt.Sprintf("Found %d subdomains", stats.SubdomainsFound))
	return nil
}

func runHttpx() error {
	logMessage("INFO", "Running httpx for live host detection")
	
	inputFile := filepath.Join(config.OutputDir, "temp", "subdomains.txt")
	outputFile := filepath.Join(config.OutputDir, "temp", "live_hosts.txt")
	
	args := []string{
		"-l", inputFile,
		"-o", outputFile,
		"-threads", strconv.Itoa(config.Threads),
		"-timeout", strconv.Itoa(config.Timeout),
		"-retries", strconv.Itoa(config.RetryMax),
		"-silent",
	}
	
	if config.Insecure {
		args = append(args, "-verify-ssl=false")
	}
	
	if config.FollowRedirect {
		args = append(args, "-follow-redirects")
	}
	
	cmd := exec.CommandContext(ctx, "httpx", args...)
	
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("httpx execution failed: %w", err)
	}
	
	// Count live hosts
	if content, err := os.ReadFile(outputFile); err == nil {
		lines := strings.Split(strings.TrimSpace(string(content)), "\n")
		if len(lines) > 0 && lines[0] != "" {
			stats.mu.Lock()
			stats.LiveHosts = len(lines)
			stats.mu.Unlock()
		}
	}
	
	logMessage("INFO", fmt.Sprintf("Found %d live hosts", stats.LiveHosts))
	return nil
}

func runCrawling() error {
	logMessage("INFO", "Running URL crawling")
	
	// Run waybackurls
	if err := runWaybackurls(); err != nil {
		logMessage("WARN", fmt.Sprintf("Waybackurls failed: %v", err))
	}
	
	// Run katana
	if err := runKatana(); err != nil {
		logMessage("WARN", fmt.Sprintf("Katana failed: %v", err))
	}
	
	// Combine and filter URLs
	return combineAndFilterURLs()
}

func runWaybackurls() error {
	outputFile := filepath.Join(config.OutputDir, "temp", "wayback_urls.txt")
	
	cmd := exec.CommandContext(ctx, "waybackurls", config.Domain)
	
	output, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("waybackurls execution failed: %w", err)
	}
	
	return os.WriteFile(outputFile, output, 0644)
}

func runKatana() error {
	inputFile := filepath.Join(config.OutputDir, "temp", "live_hosts.txt")
	outputFile := filepath.Join(config.OutputDir, "temp", "katana_urls.txt")
	
	args := []string{
		"-list", inputFile,
		"-o", outputFile,
		"-d", strconv.Itoa(config.Timeout),
		"-c", strconv.Itoa(config.Threads),
		"-silent",
	}
	
	cmd := exec.CommandContext(ctx, "katana", args...)
	
	return cmd.Run()
}

func combineAndFilterURLs() error {
	logMessage("INFO", "Combining and filtering URLs")
	
	var allURLs []string
	
	// Read wayback URLs
	if content, err := os.ReadFile(filepath.Join(config.OutputDir, "temp", "wayback_urls.txt")); err == nil {
		urls := strings.Split(string(content), "\n")
		allURLs = append(allURLs, urls...)
	}
	
	// Read katana URLs
	if content, err := os.ReadFile(filepath.Join(config.OutputDir, "temp", "katana_urls.txt")); err == nil {
		urls := strings.Split(string(content), "\n")
		allURLs = append(allURLs, urls...)
	}
	
	// Filter and deduplicate URLs
	uniqueURLs := make(map[string]bool)
	var filteredURLs []string
	var juicyURLs []string
	
	for _, url := range allURLs {
		url = strings.TrimSpace(url)
		if url == "" || uniqueURLs[url] || !isValidURL(url) {
			continue
		}
		
		uniqueURLs[url] = true
		filteredURLs = append(filteredURLs, url)
		
		if isJuicyURL(url) {
			juicyURLs = append(juicyURLs, url)
		}
	}
	
	stats.mu.Lock()
	stats.URLsCrawled = len(filteredURLs)
	stats.mu.Unlock()
	
	// Save all URLs
	allURLsFile := filepath.Join(config.OutputDir, "temp", "all_urls.txt")
	if err := os.WriteFile(allURLsFile, []byte(strings.Join(filteredURLs, "\n")), 0644); err != nil {
		return fmt.Errorf("failed to write all URLs: %w", err)
	}
	
	// Save juicy URLs
	juicyURLsFile := filepath.Join(config.OutputDir, "juicy_urls.txt")
	if err := os.WriteFile(juicyURLsFile, []byte(strings.Join(juicyURLs, "\n")), 0644); err != nil {
		return fmt.Errorf("failed to write juicy URLs: %w", err)
	}
	
	logMessage("INFO", fmt.Sprintf("Found %d total URLs, %d juicy URLs", len(filteredURLs), len(juicyURLs)))
	return nil
}

func isValidURL(url string) bool {
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return false
	}
	
	// Block localhost and private IPs
	if strings.Contains(url, "localhost") || 
	   strings.Contains(url, "127.0.0.1") ||
	   strings.Contains(url, "192.168.") ||
	   strings.Contains(url, "10.") ||
	   strings.Contains(url, "172.16.") {
		return false
	}
	
	return true
}

func isJuicyURL(url string) bool {
	urlLower := strings.ToLower(url)
	
	for _, pattern := range juicyPatterns {
		if strings.Contains(urlLower, pattern) {
			return true
		}
	}
	
	return false
}

func analyzeFiles() error {
	logMessage("INFO", "Starting file analysis")
	
	var urlsToAnalyze []string
	
	if config.AnalyzeAll {
		// Analyze all URLs
		content, err := os.ReadFile(filepath.Join(config.OutputDir, "temp", "all_urls.txt"))
		if err != nil {
			return fmt.Errorf("failed to read all URLs: %w", err)
		}
		urlsToAnalyze = strings.Split(string(content), "\n")
	} else {
		// Analyze only juicy URLs
		content, err := os.ReadFile(filepath.Join(config.OutputDir, "juicy_urls.txt"))
		if err != nil {
			return fmt.Errorf("failed to read juicy URLs: %w", err)
		}
		urlsToAnalyze = strings.Split(string(content), "\n")
	}
	
	var wg sync.WaitGroup
	semaphore := make(chan struct{}, config.Threads)
	
	for _, url := range urlsToAnalyze {
		url = strings.TrimSpace(url)
		if url == "" {
			continue
		}
		
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()
			
			if err := analyzeJS(u); err != nil {
				logMessage("DEBUG", fmt.Sprintf("Failed to analyze %s: %v", u, err))
				stats.mu.Lock()
				stats.Errors++
				stats.mu.Unlock()
			}
		}(url)
	}
	
	wg.Wait()
	logMessage("INFO", fmt.Sprintf("File analysis completed. Downloaded %d files", stats.FilesDownloaded))
	return nil
}

func analyzeJS(url string) error {
	// Rate limiting
	if err := limiter.Wait(ctx); err != nil {
		return err
	}
	
	// Check if URL points to a JavaScript file or potentially interesting content
	if !strings.HasSuffix(strings.ToLower(url), ".js") && 
	   !strings.Contains(strings.ToLower(url), "javascript") &&
	   !isJuicyURL(url) {
		return nil
	}
	
	// Create HTTP client with timeout
	client := &http.Client{
		Timeout: time.Duration(config.Timeout) * time.Second,
	}
	
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	
	req.Header.Set("User-Agent", config.UserAgent)
	
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch URL: %w", err)
	}
	defer resp.Body.Close()
	
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	
	// Check content size
	maxSize := int64(config.MaxFileSize * 1024 * 1024) // Convert MB to bytes
	if resp.ContentLength > maxSize {
		return fmt.Errorf("file too large: %d bytes", resp.ContentLength)
	}
	
	// Read content with size limit
	content, err := io.ReadAll(io.LimitReader(resp.Body, maxSize))
	if err != nil {
		return fmt.Errorf("failed to read content: %w", err)
	}
	
	// Save file
	filename := sanitizeFilename(url)
	filePath := filepath.Join(config.OutputDir, "downloads", filename)
	
	if err := os.WriteFile(filePath, content, 0644); err != nil {
		return fmt.Errorf("failed to save file: %w", err)
	}
	
	stats.mu.Lock()
	stats.FilesDownloaded++
	stats.mu.Unlock()
	
	// Analyze content for secrets
	secrets := findSecrets(string(content))
	if len(secrets) > 0 {
		stats.mu.Lock()
		stats.SecretsFound += len(secrets)
		stats.mu.Unlock()
		
		// Save secrets
		secretsFile := filepath.Join(config.OutputDir, "report", "secrets.txt")
		file, err := os.OpenFile(secretsFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return fmt.Errorf("failed to open secrets file: %w", err)
		}
		defer file.Close()
		
		for _, secret := range secrets {
			fmt.Fprintf(file, "[%s] %s: %s\n", url, secret.Type, secret.Value)
		}
		
		logMessage("INFO", fmt.Sprintf("Found %d secrets in %s", len(secrets), url))
	}
	
	return nil
}

func sanitizeFilename(url string) string {
	// Remove protocol
	filename := strings.TrimPrefix(url, "https://")
	filename = strings.TrimPrefix(filename, "http://")
	
	// Replace invalid characters
	invalidChars := regexp.MustCompile(`[<>:"/\\|?*]`)
	filename = invalidChars.ReplaceAllString(filename, "_")
	
	// Limit length
	if len(filename) > 200 {
		filename = filename[:200]
	}
	
	// Ensure it has an extension
	ext := filepath.Ext(filename)
	if ext == "" || strings.Contains(ext, "_") {
		filename += ".txt"
	}
	
	return filename
}

type Secret struct {
	Type  string
	Value string
}

func findSecrets(content string) []Secret {
	var secrets []Secret
	
	for _, pattern := range secretPatterns {
		matches := pattern.pattern.FindAllString(content, -1)
		for _, match := range matches {
			// Filter out false positives
			if isValidSecret(match, pattern.name) {
				secrets = append(secrets, Secret{
					Type:  pattern.name,
					Value: match,
				})
			}
		}
	}
	
	return secrets
}

func isValidSecret(value, secretType string) bool {
	// Filter out common false positives
	falsePositives := []string{
		"example", "test", "demo", "sample", "placeholder", "fake",
		"your_key_here", "insert_key_here", "api_key_here",
		"xxxxxxxx", "00000000", "11111111", "12345678",
	}
	
	valueLower := strings.ToLower(value)
	for _, fp := range falsePositives {
		if strings.Contains(valueLower, fp) {
			return false
		}
	}
	
	// Additional validation based on secret type
	switch secretType {
	case "AWS Access Key":
		return len(value) >= 16 && len(value) <= 128 && strings.HasPrefix(value, "AKIA")
	case "JWT Token":
		parts := strings.Split(value, ".")
		return len(parts) == 3 && len(parts[0]) > 0 && len(parts[1]) > 0 && len(parts[2]) > 0
	default:
		return len(value) >= 10 // Minimum length for most secrets
	}
}

func generateReport() error {
	logMessage("INFO", "Generating final report")
	
	reportFile := filepath.Join(config.OutputDir, "report", "summary.txt")
	file, err := os.OpenFile(reportFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return fmt.Errorf("failed to create report file: %w", err)
	}
	defer file.Close()
	
	duration := time.Since(stats.StartTime)
	
	fmt.Fprintf(file, "Kalinetra Reconnaissance Report\n")
	fmt.Fprintf(file, "==============================\n\n")
	fmt.Fprintf(file, "Target Domain: %s\n", config.Domain)
	fmt.Fprintf(file, "Scan Date: %s\n", stats.StartTime.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(file, "Duration: %v\n\n", duration)
	
	fmt.Fprintf(file, "Statistics:\n")
	fmt.Fprintf(file, "-----------\n")
	fmt.Fprintf(file, "Subdomains Found: %d\n", stats.SubdomainsFound)
	fmt.Fprintf(file, "Live Hosts: %d\n", stats.LiveHosts)
	fmt.Fprintf(file, "URLs Crawled: %d\n", stats.URLsCrawled)
	fmt.Fprintf(file, "Files Downloaded: %d\n", stats.FilesDownloaded)
	fmt.Fprintf(file, "Secrets Found: %d\n", stats.SecretsFound)
	fmt.Fprintf(file, "Errors: %d\n\n", stats.Errors)
	
	fmt.Fprintf(file, "Configuration:\n")
	fmt.Fprintf(file, "--------------\n")
	fmt.Fprintf(file, "Threads: %d\n", config.Threads)
	fmt.Fprintf(file, "Timeout: %d seconds\n", config.Timeout)
	fmt.Fprintf(file, "Rate Limit: %d req/sec\n", config.RateLimit)
	fmt.Fprintf(file, "Max File Size: %d MB\n", config.MaxFileSize)
	fmt.Fprintf(file, "Juicy Mode: %t\n", config.JuicyMode)
	fmt.Fprintf(file, "Analyze All: %t\n", config.AnalyzeAll)
	
	logMessage("INFO", "Report generated successfully")
	return nil
}

func cleanTemp() {
	if !config.KeepTemp {
		tempDir := filepath.Join(config.OutputDir, "temp")
		if err := os.RemoveAll(tempDir); err != nil {
			logMessage("WARN", fmt.Sprintf("Failed to clean temp directory: %v", err))
		} else {
			logMessage("DEBUG", "Cleaned temporary files")
		}
	}
}