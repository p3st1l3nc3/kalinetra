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

**Version 1.2.0** - *Production Ready*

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
Kalinetra is a comprehensive reconnaissance tool that automates security assessment workflows:  
- **Subdomain Discovery** - Find all subdomains using multiple sources
- **Live Host Detection** - Identify active services and technologies  
- **URL Crawling** - Discover hidden endpoints and sensitive paths
- **File Analysis** - Download and analyze JavaScript files for secrets
- **Secret Detection** - Find API keys, tokens, credentials, and sensitive data
- **Comprehensive Reporting** - Generate detailed reports with statistics

Built with enterprise security standards and modern Go practices.  

## Key Features
- 🚀 **High Performance** - Multi-threaded scanning with configurable concurrency
- 🔒 **Security First** - Input validation, file size limits, and secure defaults
- 📊 **Comprehensive Reporting** - Detailed statistics and structured output
- 🛡️ **Advanced Secret Detection** - Enhanced patterns for modern tokens and APIs
- ⚙️ **Highly Configurable** - 15+ command-line flags for fine-tuning
- 🧪 **Production Ready** - Comprehensive error handling and logging
- ✅ **Fully Tested** - Complete test suite with benchmarks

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
# Check Go version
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
| `-threads` | `50` | Number of concurrent threads (1-200) |  
| `-timeout` | `30` | HTTP timeout in seconds (5-300) |  
| `-rate-limit` | `5` | HTTP requests per second (1-100) |  
| `-retry-max` | `3` | Maximum HTTP request retries (1-10) |  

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
| `-user-agent` | `Kalinetra/1.2.0` | Custom User-Agent string |  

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
| `-config` | Load configuration from file |  

---

## Output Structure  
```text
output/
├── downloads/              # Downloaded JavaScript and sensitive files
│   ├── domain.com_file1.js
│   └── domain.com_file2.js
├── temp/                   # Temporary processing files (cleaned unless -keep-temp)
│   ├── subdomains.txt
│   ├── live_hosts.txt
│   └── crawled_urls.txt
├── report/                 # Analysis results and reports
│   ├── secrets.txt         # Discovered secrets and credentials
│   ├── report.json         # Comprehensive JSON report with statistics
│   └── summary.txt         # Human-readable summary
├── logs/                   # Detailed logging
│   └── kalinetra.log       # Complete operation log
└── juicy_urls.txt          # High-value endpoints and sensitive URLs
```

### Report Contents
- **secrets.txt**: API keys, tokens, credentials, database strings
- **report.json**: Structured data with statistics, timings, and findings
- **summary.txt**: Executive summary with key metrics
- **juicy_urls.txt**: Admin panels, config files, sensitive endpoints

---

## Security Features

### Input Validation & Sanitization
- **Domain Validation**: Strict RFC-compliant domain checking
- **URL Filtering**: Blocks localhost, private IPs, and malformed URLs
- **File Sanitization**: Safe filename generation and path traversal prevention
- **Size Limits**: Configurable file size limits to prevent resource exhaustion

### Enhanced Secret Detection
Kalinetra detects a wide range of sensitive information:
- **API Keys**: AWS, Google Cloud, Azure, GitHub, Slack, etc.
- **Authentication**: JWT tokens, OAuth tokens, session cookies
- **Database**: Connection strings, credentials, MongoDB URIs
- **Infrastructure**: Docker configs, Kubernetes secrets, SSH keys
- **Custom Patterns**: Easily extensible regex patterns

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
- ✅ URL validation and filtering  
- ✅ Configuration validation
- ✅ File operations and directory management
- ✅ Logging and error handling
- ✅ Context timeout handling
- ✅ Performance benchmarks

---

## Important Notes  

### Prerequisites
- **Go 1.21+**: Required for building and running
- **External Tools**: Subfinder, HTTPX, Waybackurls, and Katana must be in PATH
- **Permissions**: Ensure tools have proper execution permissions

### Legal & Ethical Use
⚠️ **IMPORTANT**: Only scan targets you own or have explicit written permission to test. Unauthorized scanning may violate laws and terms of service.

### Performance Considerations
- **Memory Usage**: Large scans may consume significant memory
- **Network Impact**: High thread counts can generate substantial traffic
- **Rate Limiting**: Respect target servers with appropriate rate limits

### Customization
- **Secret Patterns**: Modify detection patterns in `kalinetra.go`
- **Juicy URLs**: Customize endpoint patterns for your environment
- **Output Format**: Extend reporting functionality as needed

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
