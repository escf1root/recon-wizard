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
- **Vulnerability Checks**: Pick variants (XSS, HTML/header injection, SQLi, SSTI, LFI, open redirect, CORS, CRLF, OAuth, deserialization) or `all`/`deep`, then get safe probe results plus a `oneliners.txt` playbook. Nuclei hits and probe candidates merge into `findings.txt`
- **Noise Filtering**: Drops `.js`/static/CDN assets, dead hosts, tracking-only parameters, and duplicate parameter shapes before Nuclei or native probes run
- **Decision-Oriented Results**: `findings.txt` labels each candidate `[VERIFY]` (needs manual confirmation) or `[INFO]` (lead/hardening note)
- **Direct URL Test**: `--test-url` checks a single link/parameter without rerunning recon
- **Manual Targets**: Parameterized URLs grouped for IDOR, LFI, SSRF, command injection, GraphQL, race, upload, and serialized-data review
### 🧪 Payload Corpus
`recon_wizard/payloads/` is a curated subset of [coffinxp/loxs](https://github.com/coffinxp/loxs) (BSD-3, see `ATTRIBUTION.md`). Deep mode rotates XSS, XSS polyglot, open-redirect and LFI payloads per URL. Time-based SQLi payloads are excluded so probes stay non-destructive.
Load the full corpus at runtime:
```bash
git clone --depth 1 https://github.com/coffinxp/loxs.git ~/loxs
export RECONWIZARD_LOXS_DIR=~/loxs/payloads
```
Optional [AlbusSec/Penetration-List](https://github.com/AlbusSec/Penetration-List) payloads are not bundled because its repository declares no license. After reviewing its terms, point the loader at a local clone:
```bash
git clone --depth 1 https://github.com/AlbusSec/Penetration-List.git ~/Penetration-List
export RECONWIZARD_PENLIST_DIR=~/Penetration-List
```
Deep mode then samples its XSS, redirect, and LFI lists. Manual-only payload references and instructions live in `recon_wizard/payloads/manual/MANUAL.md`; scanner does not auto-send SSRF, command injection, blind-XSS, or Log4Shell payloads.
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
- Python 3.9+ (recommended; code uses modern standard-library/runtime features)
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

### Kali Linux quick check

After the required Go tools are installed and available on `PATH`, verify the checkout without scanning a public target:

```bash
python3 -m compileall -q main.py recon_wizard tests
python3 tests/test_core.py
python3 main.py --help
```

To check a URL directly, use only an authorized target. `--test-url` skips the recon toolchain; it still sends HTTP requests to the specified host:

```bash
python3 main.py --test-url 'https://AUTHORIZED-TARGET/path?id=1' --vuln xss,sqli --param id --output-dir ./results
```

Scans save selections and stage checkpoints in `<output-dir>/state.json`. To continue after a shutdown, reopen the VM and run:

```bash
python3 main.py --resume-from ./results
# Or find the latest state.json below the current directory:
python3 main.py --continue-last
```

When Ctrl+C interrupts a running command, choose `c` (continue with later stages), `s` (skip current stage), `p` (pause and resume later), or `q` (quit). An interrupted external command restarts from its beginning after resume. Completed vulnerability URLs are checkpointed in `vuln_candidates.txt.progress.json`. Keep project and results on persistent storage; copy `results/` with the same project version to resume elsewhere. Sudden power loss can lose the active tool's partial output; that tool stage may need to rerun.

### Interpreting scan results

- Reflected text alone is not proof of XSS. Probe output distinguishes a marker-only reflection from an active-looking HTML/script reflection; manually verify in a browser before reporting.
- Header findings (`X-Forwarded-Host`, `Forwarded`, and deep-mode `Host`) are canary reflections, not confirmed cache poisoning. Confirm cache behavior and exploitability manually.
- CORS findings require the scanner's test origin to be reflected with `Access-Control-Allow-Credentials: true`. Browser policy and actual sensitive responses still need manual validation.
- JS secret matches are static pattern matches, not proof a credential is valid. Review `secret.txt`, confirm the value is not a placeholder, and validate safely with the asset owner.
- JS fetch errors are inconclusive network failures. Inspect their exception-type counts and retry only reachable assets; a timeout is not a vulnerability.
- Default Nuclei profile limits traffic to 5 requests/second, excludes selected intrusive/DoS/fuzz/bruteforce tags, and scans medium/high/critical severities. Template scans can still be noisy and may use OAST; run only with authorization. Use `-nt` for a custom template set.
- `nuclei_targets.txt` is the filtered list actually scanned: live hosts plus in-scope application paths, excluding static assets and duplicate parameter shapes. `subdomain.txt`, `js_endpoints.txt`, and `vuln_targets.txt` are discovery leads, not vulnerability findings. Confirm each finding independently.

For full recon, install the required tools listed below. Do not copy a Windows `.venv`, generated results, or Windows absolute paths to Kali; clone/export the source and install dependencies in Kali.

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
  python3 main.py                        (interactive menu: pick link + steps 1-7)
  python3 main.py <link> [OPTIONS]   (e.g. https://example.com or example.com)

Options:
  -t, --target TARGET           Optional alias for <link>
  -o, --output-dir OUTPUT_DIR   Directory to save results (default: ./results)
  -sf, --secretfinder-path PATH Optional SecretFinder.py (built-in JS analyzer if omitted)
  -nt, --nuclei-templates PATH  Path to custom Nuclei templates directory.
                                If not provided, default Nuclei templates are used.
  -c, --concurrency N           Parallel workers for JS analysis (default: 20)
  -p, --profile P               fast | balanced (default) | deep
  --steps LIST                  Run only chosen steps, e.g. 1,2,3 (1-7; 6 = Nuclei, 7 = safe probes)
  --vuln LIST                   Vuln variants: xss,html_injection,ssrf,rce,graphql,sqli,ssti,lfi,open_redirect,cors,crlf,oauth,deserialization,header_injection | all | deep
  --test-url URL                Test a URL directly, skips recon (comma-separated)
  --param NAME                  Only inject into these query parameters (comma-separated)
  --deep                        Use extended payload corpus (xss, redirect, lfi, extra headers)
  --probe-rate N                Cap native probe traffic at N requests/second (0 = off)
  --exclude REGEX               Drop matching URLs before Nuclei/probes (comma-separated)
  --resume                      Skip stages already finished (state.json)
  --resume-from DIR             Resume saved scan from DIR/state.json
  --continue-last               Find latest saved scan below current directory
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



