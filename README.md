# Kalinetra: Yet Another Automated Reconnaissance Tool  
**Practical Security Scanning Without the Fluff**  

```text
 __           .__  .__               __                 
|  | _______  |  | |__| ____   _____/  |_____________   
|  |/ /\__  \ |  | |  |/    \_/ __ \   __\_  __ \__  \  
|    <  / __ \|  |_|  |   |  \  ___/|  |  |  | \/ __ \_
|__|_ \(____  /____/__|___|  /\___  >__|  |__|  (____  /
     \/     \/             \/     \/                 \/ 
```

## Table of Contents
- [What It Does](#what-it-does)
- [Installation](#installation)
- [Usage Examples](#usage-examples)
- [Command Reference](#command-reference)
- [Output Files](#output-files)
- [Important Notes](#important-notes)
- [Contributing](#contributing)

## What It Does  
Kalinetra automates reconnaissance tasks to find:  
- Subdomains  
- Live hosts  
- Sensitive URLs  
- Exposed files  
- Secrets in JavaScript  

No magic, just efficient workflow.  

---

## Installation  
1. **Install dependencies** (required):  
```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/tomnomnom/waybackurls@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
```

2. **Install Kalinetra**:  
```bash
git clone https://github.com/S13ND3R/kalinetra.git
cd kalinetra
go build -o kalinetra kalinetra.go
sudo mv kalinetra /usr/local/bin/
```

---

## Usage Examples  

### Basic Scan  
```bash
kalinetra example.com
```
- Finds subdomains  
- Checks live hosts  
- Outputs to `./output`  

### Full Assessment  
```bash
kalinetra -output client_assets -threads 100 example.com
```
- Faster scan with more threads  
- Saves results to `client_assets`  

### Sensitive Target Hunting  
```bash
kalinetra -juicy-mode -keep-temp target.com
```
- Aggressive detection of critical endpoints  
- Keeps temporary files for analysis  

### Stealthy Scanning  
```bash
kalinetra -rate-limit 2 -timeout 20 monitored-site.com
```
- Slower scanning to avoid detection  
- Longer timeouts for complex networks  

---

## Command Reference  
| Flag | Description |  
|------|-------------|  
| `-output` | Output directory (default: `output`) |  
| `-threads` | Concurrent threads (default: `50`) |  
| `-timeout` | Timeout in seconds (default: `10`) |  
| `-juicy-mode` | Find high-risk endpoints |  
| `-rate-limit` | Requests per second (default: `5`) |  
| `-keep-temp` | Keep temporary files |  

---

## Output Files  
```text
output/
├── downloads/       # Downloaded sensitive files
├── report/
│   ├── log.txt      # Operation log
│   ├── report.json  # All findings
│   └── secrets.txt  # Found credentials
└── juicy_urls.txt   # Critical URLs
```

---

## Important Notes  
1. **Required Tools**: Subfinder, HTTPX, Waybackurls, and Katana must be in PATH  
2. **Legal Use**: Only scan authorized targets you own or have explicit permission to test  
3. **Customization**: Modify `juicyPatterns` in [kalinetra.go](kalinetra.go) for custom detection patterns  

---

## Contributing
Found a bug or want to add a feature? Feel free to open an issue or submit a pull request. We welcome contributions that make Kalinetra more effective and user-friendly!
