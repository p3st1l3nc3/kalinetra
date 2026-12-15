# Kalinetra: Advanced Automated Reconnaissance Tool  
**Enterprise-Grade Security Scanning with Modern Standards**  

```text
 __           .__  .__               __                 
|  | _______  |  | |__| ____   _____/  |_____________   
|  |/ /\__  \ |  | |  |/    \_/ __ \   __\_  __ \__  \  
|    <  / __ \|  |_|  |   |  \  ___/|  |  |  | \/ __ \_
|__|_ \(____  /____/__|___|  /\___  >__|  |__|  (____  /
     \/     \/             \/     \/                 \/ 
```

**Version 2.0.0** - *Production Ready*

## Table of Contents
- [What It Does](#what-it-does)
- [Key Features](#key-features)
- [Installation](#installation)
- [Usage Examples](#usage-examples)
- [Command Reference](#command-reference)
- [Output Structure](#output-structure)
- [Security Features](#security-features)
- [Testing](#testing)
- [Important Notes](#important-notes)
- [Contributing](#contributing)

## What It Does  
Kalinetra is a comprehensive reconnaissance tool that automates security assessment workflows in 4 phases:  

### Phase 1: Subdomain Discovery
- Uses **Subfinder** to enumerate subdomains from multiple sources
- Discovers hidden and forgotten subdomains

### Phase 2: Live Host Detection  
- Uses **HTTPX** to identify active hosts and services
- Configurable threading, timeouts, and SSL verification
- Filters out inactive targets for efficient scanning

### Phase 3: URL Discovery
- **Waybackurls**: Discovers historical URLs from Wayback Machine
- **Katana**: Active crawling of live hosts for current endpoints
- Intelligent filtering and deduplication of discovered URLs

### Phase 4: File Analysis & Secret Detection
- Downloads JavaScript files and sensitive content
- Analyzes content using 20+ secret detection patterns
- Identifies API keys, tokens, credentials, and sensitive data
- Advanced false positive filtering

Built with enterprise security standards and modern Go practices.  

## Key Features
- 🚀 **High Performance** - Multi-threaded scanning with configurable concurrency (1-200 threads)
- 🔒 **Security First** - Input validation, file size limits, and secure defaults
- 📊 **Comprehensive Reporting** - Detailed statistics and structured output
- 🛡️ **Advanced Secret Detection** - 20+ patterns for modern tokens and APIs with false positive filtering
- ⚙️ **Highly Configurable** - 15+ command-line flags for fine-tuning
- 🧪 **Production Ready** - Comprehensive error handling, logging, and graceful shutdown
- ✅ **Well Tested** - Test suite with unit tests and benchmarks

---

## Installation  

### Method 1: Go Install (Recommended)
The easiest way to install Kalinetra:
```bash
# Install Kalinetra directly from GitHub
go install github.com/S13ND3R/kalinetra/cmd/kalinetra@latest

# Verify installation
kalinetra --version
```

### Method 2: Build from Source
```bash
git clone https://github.com/S13ND3R/kalinetra.git
cd kalinetra
go build -o kalinetra ./cmd/kalinetra
sudo mv kalinetra /usr/local/bin/
```

### Prerequisites
Ensure you have Go 1.24+ and required tools installed:
```bash
# Check Go version (minimum 1.24.0 required)
go version

# Install core reconnaissance tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/tomnomnom/waybackurls@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
```

### Verify Installation
```bash
kalinetra --version
kalinetra --help
```

---

## Usage Examples  

### Quick Start
```bash
# Basic reconnaissance scan
kalinetra example.com
```
**Output**: Subdomains, live hosts, and basic analysis in `./output/`

### Production Scanning
```bash
# High-performance scan with custom output
kalinetra -output client_assessment -threads 100 -verbose example.com
```
**Features**: Fast scanning, detailed logging, organized results

### Security-Focused Assessment
```bash
# Aggressive secret hunting with all analysis
kalinetra -juicy-mode -analyze-all -max-file-size 100 target.com
```
**Features**: Enhanced secret detection, larger file analysis, comprehensive coverage

### Stealth Mode
```bash
# Low-profile scanning for monitored targets
kalinetra -rate-limit 2 -timeout 60 -user-agent "Mozilla/5.0..." monitored-site.com
```
**Features**: Slow requests, custom user agent, extended timeouts

### Enterprise Configuration
```bash
# Full-featured scan with security controls
kalinetra \
  -output enterprise_scan \
  -threads 75 \
  -rate-limit 10 \
  -timeout 45 \
  -retry-max 5 \
  -max-file-size 200 \
  -verbose \
  -follow-redirects \
  -log-file custom.log \
  enterprise.com
```  

---

## Command Reference  

### Core Options
| Flag | Default | Description |  
|------|---------|-------------|  
| `-output` | `output` | Output directory for all results |  
| `-threads` | `50` | Number of concurrent threads (1-500) |  
| `-timeout` | `30` | HTTP timeout in seconds (5-600) |  
| `-rate-limit` | `5` | HTTP requests per second (1-1000) |  
| `-retry-max` | `3` | Maximum HTTP request retries (1-10) |  
| `-crawl-depth` | `3` | Maximum crawl depth for Katana (1-20) |  

### Analysis Control
| Flag | Default | Description |  
|------|---------|-------------|  
| `-juicy-mode` | `false` | Enable aggressive endpoint detection |  
| `-analyze-all` | `false` | Analyze all URLs for secrets, not just juicy ones |  
| `-skip-download` | `false` | Skip file downloads, URLs only |  
| `-max-file-size` | `50` | Maximum file download size in MB |  

### Security & Stealth
| Flag | Default | Description |  
|------|---------|-------------|  
| `-insecure` | `false` | Skip SSL certificate verification |  
| `-follow-redirects` | `true` | Follow HTTP redirects |  
| `-user-agent` | `Kalinetra/2.0.0` | Custom User-Agent string |  

### Logging & Output
| Flag | Default | Description |  
|------|---------|-------------|  
| `-verbose` | `false` | Enable detailed logging |  
| `-log-file` | `output/logs/kalinetra.log` | Custom log file path |  
| `-keep-temp` | `false` | Preserve temporary files |  
| `-clean` | `true` | Clean output directories before scan |  

### Utility
| Flag | Description |  
|------|-------------|  
| `-help` | Show help message and exit |  
| `-version` | Display version information |  

---

## Output Structure  
```text
output/
├── downloads/              # Downloaded JavaScript and sensitive files
│   ├── domain.com_file1.js
│   └── domain.com_file2.js
├── temp/                   # Temporary processing files (cleaned unless -keep-temp)
│   ├── subdomains.txt
│   ├── live_hosts.txt      # Active hosts from HTTPX
│   ├── wayback_urls.txt    # URLs from Wayback Machine
│   ├── katana_urls.txt     # URLs from Katana crawler
│   └── all_urls.txt        # Combined and filtered URLs
├── report/                 # Analysis results and reports
│   ├── secrets.txt         # Discovered secrets and credentials
│   ├── secrets.json        # Discovered secrets, one JSON record per line
│   ├── summary.txt         # Human-readable summary report
│   └── summary.json        # Machine-readable summary report
├── logs/                   # Detailed logging
│   └── kalinetra.log       # Complete operation log
└── juicy_urls.txt          # High-value endpoints and sensitive URLs
```

### Report Contents
- **secrets.txt / secrets.json**: API keys, tokens, credentials, database strings with source URLs
- **summary.txt / summary.json**: Executive summary with statistics, configuration, and scan duration (JSON is CI/automation-friendly)
- **juicy_urls.txt**: Admin panels, config files, sensitive endpoints

---

## Security Features

### Input Validation & Sanitization
- **Domain Validation**: Strict RFC-compliant domain checking
- **URL Filtering**: Blocks localhost, loopback, RFC1918, CGNAT, link-local, multicast, IPv6 ULA, and cloud metadata addresses
- **Scope Enforcement**: Crawled URLs are restricted to the target domain and its subdomains
- **File Sanitization**: Safe filename generation and path traversal prevention
- **Size Limits**: Configurable file size limits to prevent resource exhaustion

### Enhanced Secret Detection
Kalinetra detects 50+ types of sensitive information including:
- **Cloud Providers**: AWS Access/Secret/Session Keys, Google API Keys & OAuth, Azure Client Secrets & Connection Strings, Cloudflare, Heroku
- **Version Control**: GitHub tokens (PAT, fine-grained PAT, OAuth, App, refresh), GitLab PATs, Travis CI
- **AI Services**: OpenAI (project & legacy), Anthropic, Groq, xAI, Perplexity, Mistral, Hugging Face, Databricks
- **Communication**: Slack tokens/webhooks, Discord webhooks & bot tokens, Telegram bot tokens, Twilio
- **Payment & Commerce**: Stripe (live/test/publishable), Shopify, Square
- **Email & Delivery**: SendGrid, Mailgun, Postmark, Mailchimp, Sendinblue
- **Database**: MongoDB URIs, Redis URLs, Postgres/MySQL/MSSQL/AMQP connection strings with credentials
- **Infrastructure**: Docker configs, Kubernetes secrets, SSH private keys, Firebase URLs
- **Packages & SaaS**: npm, PyPI, Grafana, Linear, Notion, Airtable, Mapbox
- **Advanced Filtering**: Entropy analysis, per-type validation, and false positive detection

### Security Controls
- **Rate Limiting**: Configurable request throttling
- **SSL Verification**: Optional certificate validation bypass
- **User Agent Control**: Custom user agent strings for stealth
- **Timeout Management**: Prevents hanging requests
- **Graceful Shutdown**: Proper cleanup on interruption

---

## Testing

Kalinetra includes a comprehensive test suite ensuring reliability:

```bash
# Run all tests
go test -v

# Run benchmarks
go test -bench=.

# Check test coverage
go test -cover
```

### Test Coverage
- ✅ Domain validation and sanitization
- ✅ URL validation and filtering (including security checks)
- ✅ Secret detection patterns and validation
- ✅ Juicy URL identification
- ✅ Filename sanitization
- ✅ Version and author constants
- ✅ Secret report writing under concurrent load (race-detector verified)
- ✅ JSON and text report generation
- ✅ End-to-end fetch-and-detect flow against a local HTTP test server

---

## Important Notes  

### Prerequisites
- **Go 1.24+**: Required for building and running (as specified in go.mod)
- **External Tools**: Subfinder, HTTPX, Waybackurls, and Katana must be in PATH
- **Permissions**: Ensure tools have proper execution permissions

### Dependencies
The tool uses the following Go modules:
- `github.com/fatih/color v1.18.0` - Colored terminal output
- `golang.org/x/time v0.11.0` - Rate limiting functionality

### Legal & Ethical Use
⚠️ **IMPORTANT**: Only scan targets you own or have explicit written permission to test. Unauthorized scanning may violate laws and terms of service.

### Performance Considerations
- **Memory Usage**: Large scans may consume significant memory
- **Network Impact**: High thread counts can generate substantial traffic
- **Rate Limiting**: Respect target servers with appropriate rate limits

### Customization
- **Secret Patterns**: Modify detection patterns in `cmd/kalinetra/main.go` (secretPatterns variable)
- **Juicy URLs**: Customize endpoint patterns in `cmd/kalinetra/main.go` (juicyPatterns variable)
- **Output Format**: Extend reporting functionality in the `generateReport()` function

---

## Contributing

We welcome contributions that improve Kalinetra's effectiveness and reliability!

### How to Contribute
1. **Fork** the repository
2. **Create** a feature branch (`git checkout -b feature/amazing-feature`)
3. **Test** your changes (`go test -v`)
4. **Commit** your changes (`git commit -m 'Add amazing feature'`)
5. **Push** to the branch (`git push origin feature/amazing-feature`)
6. **Open** a Pull Request

### Development Guidelines
- Follow Go best practices and conventions
- Add tests for new functionality
- Update documentation for new features
- Ensure all tests pass before submitting

### Reporting Issues
- Use GitHub Issues for bug reports and feature requests
- Include detailed reproduction steps
- Provide system information and tool versions

---

**Built with ❤️ for the security community**
