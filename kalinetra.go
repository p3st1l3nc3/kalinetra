package main

import (
	"bufio"
	"context"
	"encoding/json"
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
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
	subfinder "github.com/projectdiscovery/subfinder/v2/pkg/runner"
	"golang.org/x/time/rate"
)

// Version defines the tool's version.
const Version = "1.1.0"

// Report holds the complete reconnaissance data for a domain.
type Report struct {
	Domain       string   `json:"domain"`
	Subdomains   []string `json:"subdomains"`
	LiveHosts    []string `json:"live_hosts"`
	WaybackURLs  []string `json:"wayback_urls"`
	CrawledURLs  []string `json:"crawled_urls"`
	JuicyURLs    []string `json:"juicy_urls"`
	SecretsFound []string `json:"secrets_found"`
}

// Config holds user-configurable settings.
type Config struct {
	outputDir   string
	threads     int
	timeout     int
	analyzeAll  bool
	cleanDirs   bool
	keepTemp    bool
	rateLimit   int
	retryMax    int
	logFilePath string
	juicyMode   bool // NEW: Aggressive filtering flag
}

// Global logger for console and file output.
var logger *log.Logger

// setupLogger initializes logging to console and file.
func setupLogger(logFilePath string) error {
	dir := filepath.Dir(logFilePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create log directory: %v", err)
	}

	logFile, err := os.OpenFile(logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return fmt.Errorf("failed to create log file: %v", err)
	}
	logger = log.New(io.MultiWriter(os.Stdout, logFile), "", log.Ldate|log.Ltime)
	return nil
}

// setupSignalHandler handles Ctrl+C for graceful exit.
func setupSignalHandler() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	go func() {
		<-c
		if logger != nil {
			logger.Println("[!] Interrupted. Exiting gracefully...")
		} else {
			fmt.Println("[!] Interrupted. Exiting gracefully...")
		}
		os.Exit(1)
	}()
}

// showBanner displays the ASCII art and tool info.
func showBanner() {
	banner := `
 __           .__  .__               __                 
|  | _______  |  | |__| ____   _____/  |_____________   
|  |/ /\__  \ |  | |  |/    \_/ __ \   __\_  __ \__  \  
|    <  / __ \|  |_|  |   |  \  ___/|  |  |  | \/ __ \_
|__|_ \(____  /____/__|___|  /\___  >__|  |__|  (____  /
     \/     \/             \/     \/                 \/ 
	`
	color.Red(banner)
	color.Cyan("Kalinetra: Yet Another Automated Recon Tool")
	color.Cyan("Author: s13nd3r")
	color.Cyan("Version: %s", Version)
}

// ensureDirs creates or cleans output directories based on config.
func ensureDirs(cfg *Config) error {
	dirs := []string{
		filepath.Join(cfg.outputDir, "downloads"),
		filepath.Join(cfg.outputDir, "temp"),
		filepath.Join(cfg.outputDir, "report"),
	}
	for _, dir := range dirs {
		if cfg.cleanDirs {
			if err := os.RemoveAll(dir); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("failed to clean directory %s: %v", dir, err)
			}
		}
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create directory %s: %v", dir, err)
		}
	}
	return nil
}

// checkTools verifies that required external tools are installed.
func checkTools() error {
	tools := []string{"subfinder", "httpx", "waybackurls", "katana"}
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("%s not found in PATH: %v", tool, err)
		}
	}
	return nil
}

// validateDomain checks if the input domain is valid.
func validateDomain(domain string) error {
	if domain == "" {
		return fmt.Errorf("domain cannot be empty")
	}
	if !regexp.MustCompile(`^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`).MatchString(domain) {
		return fmt.Errorf("invalid domain format: %s", domain)
	}
	return nil
}

// subdomainHunter uses subfinder to discover subdomains.
func subdomainHunter(domain string, cfg *Config) []string {
	color.Yellow("[*] Enumerating subdomains for %s", domain)
	outputFile := filepath.Join(cfg.outputDir, "temp", "subdomains.txt")
	file, err := os.Create(outputFile)
	if err != nil {
		logger.Fatalf("failed to create output file: %v", err)
	}
	defer file.Close()

	runnerOpts := &subfinder.Options{
		Domain:             []string{domain},
		Threads:            cfg.threads,
		Timeout:            cfg.timeout,
		MaxEnumerationTime: 10,
		RemoveWildcard:     true,
		Silent:             true,
		Output:             file,
	}

	runner, err := subfinder.NewRunner(runnerOpts)
	if err != nil {
		logger.Fatalf("subfinder error: %v", err)
	}

	err = runner.RunEnumeration()
	if err != nil {
		logger.Fatalf("subdomain enumeration failed: %v", err)
	}

	data, err := os.ReadFile(outputFile)
	if err != nil {
		logger.Fatalf("failed reading subdomains: %v", err)
	}

	subdomains := strings.Split(strings.TrimSpace(string(data)), "\n")
	var filteredSubs []string
	for _, sub := range subdomains {
		if sub != "" {
			filteredSubs = append(filteredSubs, sub)
		}
	}

	if cfg.juicyMode {
		color.Magenta("[+] JUICY MODE: Aggressive filtering enabled")
	}

	logger.Printf("[+] Found %d subdomains", len(filteredSubs))
	return filteredSubs
}

// probeLive uses httpx to filter live subdomains.
func probeLive(subdomains []string, cfg *Config) []string {
	if len(subdomains) == 0 {
		logger.Println("[-] No subdomains to probe")
		return []string{}
	}

	color.Cyan("[*] Probing for live subdomains...")
	tmpPath := filepath.Join(cfg.outputDir, "temp", "subs.txt")
	if err := os.WriteFile(tmpPath, []byte(strings.Join(subdomains, "\n")), 0644); err != nil {
		logger.Fatalf("failed to write subdomains to temp file: %v", err)
	}
	liveOutput := filepath.Join(cfg.outputDir, "temp", "live.txt")
	cmd := exec.Command("httpx", "-silent", "-timeout", fmt.Sprintf("%d", cfg.timeout),
		"-threads", fmt.Sprintf("%d", cfg.threads), "-o", liveOutput, "-l", tmpPath)
	if err := cmd.Run(); err != nil {
		logger.Fatalf("httpx error: %v", err)
	}
	live, err := os.ReadFile(liveOutput)
	if err != nil {
		if os.IsNotExist(err) {
			logger.Println("[-] No live hosts found")
			return []string{}
		}
		logger.Fatalf("failed reading live hosts: %v", err)
	}
	liveHosts := strings.Split(strings.TrimSpace(string(live)), "\n")
	var filteredHosts []string
	for _, host := range liveHosts {
		if host != "" {
			filteredHosts = append(filteredHosts, host)
		}
	}
	logger.Printf("[+] Found %d live hosts", len(filteredHosts))
	return filteredHosts
}

// gatherWaybackURLs collects historical URLs from Wayback Machine.
func gatherWaybackURLs(domain string, cfg *Config) []string {
	color.Cyan("[*] Gathering URLs from Wayback Machine...")
	cmd := exec.Command("waybackurls", domain)
	output, err := cmd.Output()
	if err != nil {
		logger.Fatalf("waybackurls error: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	var filteredLines []string
	for _, line := range lines {
		if line != "" {
			filteredLines = append(filteredLines, line)
		}
	}
	if err := os.WriteFile(filepath.Join(cfg.outputDir, "temp", "wayback.txt"),
		[]byte(strings.Join(filteredLines, "\n")), 0644); err != nil {
		logger.Printf("failed writing wayback URLs: %v", err)
	}
	logger.Printf("[+] Found %d wayback URLs", len(filteredLines))
	return filteredLines
}

// crawlWithKatana uses katana to crawl endpoints.
func crawlWithKatana(targets []string, cfg *Config) []string {
	if len(targets) == 0 {
		logger.Println("[-] No targets to crawl")
		return []string{}
	}

	color.Blue("[*] Crawling endpoints with katana...")
	tmpTargets := filepath.Join(cfg.outputDir, "temp", "targets.txt")
	if err := os.WriteFile(tmpTargets, []byte(strings.Join(targets, "\n")), 0644); err != nil {
		logger.Fatalf("failed writing katana targets: %v", err)
	}
	crawledOutput := filepath.Join(cfg.outputDir, "temp", "crawled.txt")
	cmd := exec.Command("katana", "-silent", "-u", tmpTargets, "-o", crawledOutput)
	if err := cmd.Run(); err != nil {
		logger.Fatalf("katana error: %v", err)
	}
	crawled, err := os.ReadFile(crawledOutput)
	if err != nil {
		if os.IsNotExist(err) {
			logger.Println("[-] No URLs crawled")
			return []string{}
		}
		logger.Fatalf("failed reading katana output: %v", err)
	}
	crawledURLs := strings.Split(strings.TrimSpace(string(crawled)), "\n")
	var filteredURLs []string
	for _, url := range crawledURLs {
		if url != "" {
			filteredURLs = append(filteredURLs, url)
		}
	}
	logger.Printf("[+] Found %d crawled URLs", len(filteredURLs))
	return filteredURLs
}

// filterEngine identifies potentially sensitive URLs.
func filterEngine(urls []string, cfg *Config) []string {
	if len(urls) == 0 {
		logger.Println("[-] No URLs to filter")
		return []string{}
	}

	color.Green("[*] Filtering juicy URLs...")
	seen := make(map[string]struct{})
	juicyPatterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)\.(bak|env|log|git|old|sql|zip|tar|gz|db|conf|ini|swp|save|tmp|backup)$`),
		regexp.MustCompile(`(?i)(\.htaccess|\.env|credentials|passwd|shadow|auth|secrets?|apikey|jwt|key|token|oauth|db_pass|admin)`),
		regexp.MustCompile(`(?i)(debug|staging|test|sandbox|internal|private|local|dev|hidden|backup|old|disabled)`),
		regexp.MustCompile(`(?i)(admin|cpanel|manage|dashboard|cms|system|superuser|root|config|console|setup)`),
		regexp.MustCompile(`(?i)(api|graphql|upload|download|dump|restore|reset|monitor|metrics)`),
		regexp.MustCompile(`(?i)(export|import|report|spreadsheet|xlsx?|csv|data\.json|dumps|records|leak|file=|attachment)`),
		regexp.MustCompile(`(?i)(aws|s3|gcp|azure|bucket|cloudfront|firebase|digitalocean|linode|cdn)`),
		regexp.MustCompile(`(?i)(shell|cmd|exec|run|inject|execute|php\?|jsp\?|cgi-bin|cmd\.exe)`),
		regexp.MustCompile(`[?&](auth|access|token|key|secret|pass|session|sid|jwt|api)=[^&]{10,}`),
	}

	// AGGRESSIVE MODE PATTERNS
	if cfg.juicyMode {
		juicyPatterns = append(juicyPatterns,
			regexp.MustCompile(`(?i)(backdoor|shell|rce|cmd\.exe)`),
			regexp.MustCompile(`\.(yaml|yml|conf|cfg|properties|config)$`),
			regexp.MustCompile(`(?i)(root|su|sudo|privilege|escalate)`),
			regexp.MustCompile(`(?i)(vpn|remote|ssh|telnet|rdp)`),
			regexp.MustCompile(`(?i)(metadata|169\.254|instance-data)`),
			regexp.MustCompile(`\.(sql|dbf|mdb|dump)$`),
		)
		color.Magenta("[!] AGGRESSIVE MODE: Activated 6 additional detection patterns")
	}

	var juicy []string
	for _, url := range urls {
		if url == "" {
			continue
		}
		if _, ok := seen[url]; ok {
			continue
		}
		seen[url] = struct{}{}
		for _, re := range juicyPatterns {
			if re.MatchString(url) {
				juicy = append(juicy, url)
				break
			}
		}
	}
	if len(juicy) > 0 {
		if err := os.WriteFile(filepath.Join(cfg.outputDir, "juicy_urls.txt"),
			[]byte(strings.Join(juicy, "\n")), 0644); err != nil {
			logger.Printf("failed writing juicy URLs: %v", err)
		}
	}
	logger.Printf("[+] Found %d juicy URLs", len(juicy))
	return juicy
}

// downloadFiles downloads files from URLs with rate-limiting and retries.
func downloadFiles(urls []string, cfg *Config) {
	if len(urls) == 0 {
		logger.Println("[-] No URLs to download")
		return
	}

	color.Magenta("[*] Downloading juicy files...")
	var wg sync.WaitGroup
	limiter := rate.NewLimiter(rate.Limit(cfg.rateLimit), cfg.rateLimit)
	client := &http.Client{
		Timeout: time.Duration(cfg.timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, link := range urls {
		if link == "" {
			continue
		}
		wg.Add(1)
		go func(link string) {
			defer wg.Done()
			var resp *http.Response
			var err error
			for attempt := 0; attempt < cfg.retryMax; attempt++ {
				if err := limiter.Wait(context.Background()); err != nil {
					logger.Printf("rate limit error for %s: %v", link, err)
					return
				}
				resp, err = client.Get(link)
				if err == nil && resp.StatusCode == 200 {
					break
				}
				if resp != nil {
					resp.Body.Close()
				}
				if attempt < cfg.retryMax-1 {
					logger.Printf("attempt %d failed for %s: %v", attempt+1, link, err)
					time.Sleep(time.Duration(attempt*500) * time.Millisecond)
				}
			}
			if err != nil || resp == nil || resp.StatusCode != 200 {
				if err != nil {
					logger.Printf("failed to download %s after %d attempts: %v", link, cfg.retryMax, err)
				} else {
					logger.Printf("failed to download %s after %d attempts (status: %d)", link, cfg.retryMax, resp.StatusCode)
				}
				return
			}
			defer resp.Body.Close()
			base := filepath.Base(link)
			if base == "." || base == "/" {
				base = "unnamed_" + fmt.Sprintf("%d", time.Now().UnixNano())
			}
			base = strings.ReplaceAll(base, "/", "_")
			base = strings.ReplaceAll(base, "\\", "_")
			base = strings.ReplaceAll(base, ":", "_")
			outPath := filepath.Join(cfg.outputDir, "downloads", base)
			out, err := os.Create(outPath)
			if err != nil {
				logger.Printf("failed to create file for %s: %v", link, err)
				return
			}
			defer out.Close()
			if _, err := io.Copy(out, resp.Body); err != nil {
				logger.Printf("failed to write file for %s: %v", link, err)
			} else {
				logger.Printf("Downloaded: %s -> %s", link, outPath)
			}
		}(link)
	}
	wg.Wait()
}

// analyzeJS scans JavaScript files for secrets concurrently.
func analyzeJS(urls []string, cfg *Config) []string {
	if len(urls) == 0 {
		logger.Println("[-] No URLs to analyze")
		return []string{}
	}

	color.Yellow("[*] Analyzing JavaScript endpoints...")
	var results []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	limiter := rate.NewLimiter(rate.Limit(cfg.rateLimit), cfg.rateLimit)
	client := &http.Client{
		Timeout: time.Duration(cfg.timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	secretPatterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)(key|token|auth|secret|password)["']?\s*[:=]\s*["'][A-Za-z0-9\-_.]{10,}`),
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`(?i)aws(.{0,20})?(secret|key)["']?\s*[:=]\s*["'][A-Za-z0-9/+=]{40}`),
		regexp.MustCompile(`[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+`),
		regexp.MustCompile(`xox[baprs]-[0-9a-zA-Z]{10,48}`),
		regexp.MustCompile(`[hH]eroku[a-zA-Z0-9]{32}`),
		regexp.MustCompile(`https?://[a-zA-Z0-9_\-]+:[a-zA-Z0-9_\-]+@`),
	}

	for _, link := range urls {
		if !cfg.analyzeAll && !strings.HasSuffix(link, ".js") {
			continue
		}
		wg.Add(1)
		go func(link string) {
			defer wg.Done()
			var resp *http.Response
			var err error
			for attempt := 0; attempt < cfg.retryMax; attempt++ {
				if err := limiter.Wait(context.Background()); err != nil {
					logger.Printf("rate limit error for %s: %v", link, err)
					return
				}
				resp, err = client.Get(link)
				if err == nil && resp.StatusCode == 200 {
					break
				}
				if resp != nil {
					resp.Body.Close()
				}
				if attempt < cfg.retryMax-1 {
					logger.Printf("attempt %d failed for %s: %v", attempt+1, link, err)
					time.Sleep(time.Duration(attempt*500) * time.Millisecond)
				}
			}
			if err != nil || resp == nil || resp.StatusCode != 200 {
				return
			}
			defer resp.Body.Close()
			contentType := resp.Header.Get("Content-Type")
			if !cfg.analyzeAll && !strings.Contains(contentType, "javascript") && !strings.HasSuffix(link, ".js") {
				return
			}
			reader := bufio.NewReader(resp.Body)
			var matches []string
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					if err == io.EOF {
						break
					}
					logger.Printf("failed reading response for %s: %v", link, err)
					return
				}
				for _, pattern := range secretPatterns {
					if lineMatches := pattern.FindAllString(line, -1); len(lineMatches) > 0 {
						matches = append(matches, lineMatches...)
					}
				}
			}
			if len(matches) > 0 {
				mu.Lock()
				results = append(results, fmt.Sprintf("%s => %v", link, matches))
				mu.Unlock()
			}
		}(link)
	}
	wg.Wait()
	if len(results) > 0 {
		if err := os.WriteFile(filepath.Join(cfg.outputDir, "report", "secrets_from_js.txt"),
			[]byte(strings.Join(results, "\n")), 0644); err != nil {
			logger.Printf("failed writing secrets: %v", err)
		}
	}
	logger.Printf("[+] Found %d secrets in JavaScript files", len(results))
	return results
}

// cleanTemp removes temporary files if not kept.
func cleanTemp(cfg *Config) {
	if !cfg.keepTemp {
		if err := os.RemoveAll(filepath.Join(cfg.outputDir, "temp")); err != nil && !os.IsNotExist(err) {
			logger.Printf("failed to clean temp directory: %v", err)
		}
	}
}

func main() {
	cfg := &Config{}
	flag.StringVar(&cfg.outputDir, "output", "output", "Output directory for results")
	flag.IntVar(&cfg.threads, "threads", 50, "Number of threads for httpx and katana")
	flag.IntVar(&cfg.timeout, "timeout", 10, "Timeout in seconds for HTTP requests and tools")
	flag.BoolVar(&cfg.analyzeAll, "analyze-all", false, "Analyze all URLs for secrets, not just juicy ones")
	flag.BoolVar(&cfg.cleanDirs, "clean", true, "Clean output directories before starting")
	flag.BoolVar(&cfg.keepTemp, "keep-temp", false, "Keep temporary files after execution")
	flag.IntVar(&cfg.rateLimit, "rate-limit", 5, "HTTP requests per second")
	flag.IntVar(&cfg.retryMax, "retry-max", 3, "Maximum HTTP request retries")
	flag.StringVar(&cfg.logFilePath, "log-file", "output/report/log.txt", "Path to log file")
	flag.BoolVar(&cfg.juicyMode, "juicy-mode", false, "Activate aggressive juicy filtering") // NEW FLAG

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Kalinetra: Yet Another Automated Recon Tool\n\n")
		fmt.Fprintf(os.Stderr, "Author: s13nd3r\n\n")
		fmt.Fprintf(os.Stderr, "Usage: %s [flags] <domain>\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExample: %s -output results -threads 100 -juicy-mode example.com\n", os.Args[0])
	}

	versionFlag := flag.Bool("version", false, "Show version and exit")
	flag.Parse()

	if *versionFlag {
		fmt.Printf("Kalinetra v%s\n", Version)
		os.Exit(0)
	}

	if len(flag.Args()) != 1 {
		flag.Usage()
		log.Fatal("\nError: Missing domain argument")
	}
	domain := flag.Args()[0]
	if err := validateDomain(domain); err != nil {
		log.Fatalf("invalid domain: %v", err)
	}

	if err := ensureDirs(cfg); err != nil {
		log.Fatalf("directory setup failed: %v", err)
	}

	if err := setupLogger(cfg.logFilePath); err != nil {
		log.Fatalf("logger setup failed: %v", err)
	}

	if err := checkTools(); err != nil {
		logger.Fatalf("tool check failed: %v", err)
	}

	setupSignalHandler()
	showBanner()

	subs := subdomainHunter(domain, cfg)
	live := probeLive(subs, cfg)
	wayback := gatherWaybackURLs(domain, cfg)
	endpoints := crawlWithKatana(live, cfg)
	combined := append(endpoints, wayback...)
	juicy := filterEngine(combined, cfg)
	downloadFiles(juicy, cfg)
	var secrets []string
	if cfg.analyzeAll {
		secrets = analyzeJS(combined, cfg)
	} else {
		secrets = analyzeJS(juicy, cfg)
	}

	report := Report{
		Domain:       domain,
		Subdomains:   subs,
		LiveHosts:    live,
		WaybackURLs:  wayback,
		CrawledURLs:  endpoints,
		JuicyURLs:    juicy,
		SecretsFound: secrets,
	}
	reportData, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		logger.Printf("failed to marshal report: %v", err)
	} else if err := os.WriteFile(filepath.Join(cfg.outputDir, "report", "report.json"), reportData, 0644); err != nil {
		logger.Printf("failed writing report: %v", err)
	}

	cleanTemp(cfg)

	color.Green("\n[+] Reconnaissance complete for %s. Found %d juicy endpoints.", domain, len(juicy))
	logger.Printf("[+] Results saved in %s", cfg.outputDir)

	if cfg.juicyMode {
		color.Magenta("[!] AGGRESSIVE MODE: Triggered additional findings")
	}
}
