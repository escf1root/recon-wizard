<!-- updated -->
<p align="center">
  <img src="images/imagewr.png" alt="ReconWizard Logo" width="500"/>
</p>
<p align="center">
  <a href="./LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License" />
  </a>
  <a href="https://github.com/escf1root/recon-wizard">
    <img src="https://img.shields.io/badge/maintained-yes-brightgreen" alt="Maintained" />
  </a>
  <a href="https://www.python.org/">
    <img src="https://img.shields.io/badge/Made%20with-Python-1f425f.svg" alt="Made With Python" />
  </a>
  <a href="https://github.com/escf1root/recon-wizard/issues">
    <img src="https://img.shields.io/github/issues/escf1root/recon-wizard" alt="GitHub Issues" />
  </a>
  <a href="https://github.com/escf1root/recon-wizard/commits/main">
    <img src="https://img.shields.io/github/last-commit/escf1root/recon-wizard" alt="Last Commit" />
  </a>
  <a href="https://github.com/escf1root/recon-wizard">
    <img src="https://img.shields.io/github/languages/top/escf1root/recon-wizard" alt="Top Language" />
  </a>
</p>

---

## 🔍 About `ReconWizard`

**ReconWizard** is a comprehensive, automated reconnaissance toolkit designed for bug bounty hunters and penetration testers. It streamlines the information gathering process by orchestrating multiple security tools into a seamless workflow, producing actionable intelligence from target domains.

### ✨ Features

- **Subdomain Enumeration**: Leverages `subfinder` to discover subdomains from multiple sources
- **Active Probing**: Uses `httpx` to filter and validate live subdomains
- **Historical Data Mining**: Extracts archived URLs with `waybackurls`
- **URL Deduplication**: Cleans and optimizes URL lists with `uro`
- **Sensitive Data Detection**: Identifies potentially sensitive files and endpoints
- **JavaScript Analysis**: Extracts and analyzes JavaScript files for hidden endpoints and secrets
- **Vulnerability Scanning**: Performs targeted vulnerability scanning with `nuclei`
- **Secret Hunting**: Integrates with `SecretFinder` to detect API keys, tokens, and credentials

### Purpose

ReconWizard automates the tedious process of reconnaissance, allowing security professionals to focus on analysis and exploitation rather than manual data collection. By combining the outputs of specialized tools into a unified workflow, it significantly reduces the time required for initial attack surface mapping.

---

## ⚠️ Critical Notice: Tool Versions

This script is **designed and tested to work with specific versions** of Go-based ProjectDiscovery tools. Using different versions **may cause the script to fail or produce unexpected results**.

### Required Tool Versions

| Tool           | Required Version                     |
| -------------- | ------------------------------------ |
| `katana`       | **v1.1.0**                           |
| `subfinder`    | **latest**                           |
| `httpx`        | ProjectDiscovery Go version (latest) |
| `waybackurls`  | **latest**                           |
| `uro`          | **latest**                           |
| `nuclei`       | **latest**                           |
| `SecretFinder` | Latest compatible version            |

---

## ⚙️ Requirements

### System Requirements

- Linux (tested on Kali Linux)
- Python 3.7++
- Go ( Version go1.24.4 linux/amd64 )

### Tool Dependencies

| Tool           | Description                | Installation Method                                                        |
| -------------- | -------------------------- | -------------------------------------------------------------------------- |
| `subfinder`    | Subdomain discovery        | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| `httpx`        | HTTP toolkit               | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest`            |
| `waybackurls`  | Archive URL fetcher        | `go install github.com/tomnomnom/waybackurls@latest`                       |
| `uro`          | URL deduplication          | `pip install uro`                                                          |
| `nuclei`       | Vulnerability scanner      | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`       |
| `katana`       | Web crawler (v1.1.0)       | `go install github.com/projectdiscovery/katana/cmd/katana@v1.1.0`          |
| `SecretFinder` | JavaScript secrets scanner | `git clone https://github.com/m4ll0k/SecretFinder`                         |

### Python Dependencies

- `colorama` (for colored output)

---

## ⚙️ Setup / Installation

### 📦 One-Line Setup (Recommended)

```bash
git clone https://github.com/escf1root/recon-wizard.git
cd recon-wizard
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 🧩 Installing Required Tools

```bash
# Install Secretfinder
git clone https://github.com/m4ll0k/SecretFinder.git secretfinder
cd secretfinder
pip3 install -r requirements.txt
cd ..

# Install katana v1.1.0
go install github.com/projectdiscovery/katana/cmd/katana@v1.1.0

# Install other required tools
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/tomnomnom/waybackurls@latest
pip install uro
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

```

## Example

```
Automated Reconnaissance Tool

Usage:
  python3 main.py                        (interactive menu: pick link + steps 1-6)
  python3 main.py <link> [OPTIONS]   (e.g. https://example.com or example.com)

Options:
  -t, --target TARGET           Optional alias for <link>
  -o, --output-dir OUTPUT_DIR   Directory to save results (default: ./results)
  -sf, --secretfinder-path PATH Optional SecretFinder.py (built-in JS analyzer if omitted)
  -nt, --nuclei-templates PATH  Path to custom Nuclei templates directory.
                                If not provided, default Nuclei templates are used.
  -c, --concurrency N           Parallel workers for JS analysis (default: 20)
  -p, --profile P               fast | balanced (default) | deep
  --steps LIST                  Run only chosen steps, e.g. 1,2,3 (1-6)
  --resume                      Skip stages already finished (state.json)
  --with-nuclei                 Run Nuclei without prompt (implied by -nt)
  --no-osint                    Skip passive OSINT subdomain APIs
  --no-katana                   Skip Katana crawling
  -h, --help                    Show this help message and exit

Example:
  python3 main.py https://example.com -o ./domain -sf /home/kali/secretfinder/ -nt /home/kali/nuclei-templates
```

## 📦 Termux users
Enter these commands 1 by 1 according to the reading
```
pkg update && pkg upgrade -y

pkg install python-pip

pkg install -y \
git \
python \
pip \
clang \
make \
libxml2 \
libxslt \
wget \
tar

nano ~/.bashrc
copy this all

export CFLAGS="-I$PREFIX/include"
export LDFLAGS="-L$PREFIX/lib"
export XML2_CONFIG=$PREFIX/bin/xml2-config
export XSLT_CONFIG=$PREFIX/bin/xslt-config
export GOPATH=$HOME/go
export PATH=$PATH:$GOPATH/bin
export CC=/data/data/com.termux/files/usr/bin/clang
export CXX=/data/data/com.termux/files/usr/bin/clang++


source ~/.bashrc

pkg install golang 

git clone https://github.com/m4ll0k/SecretFinder.git secretfinder
cd secretfinder

python -m pip install -r requirements.txt

pwd    

cd

pip install uro 
go install github.com/projectdiscovery/katana/cmd/katana@v1.1.0
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

git clone https://github.com/projectdiscovery/nuclei-templates.git ~/nuclei-templates

nuclei  ## test

git clone https://github.com/escf1root/recon-wizard.git
cd recon-wizard

Usage:
python3 main.py https://example.com -o ./domain -sf /data/data/com.termux/files/home/secretfinder/ 
```



