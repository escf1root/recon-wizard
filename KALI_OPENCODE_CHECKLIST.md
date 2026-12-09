# Checklist Pengecekan ReconWizard di OpenCode (Kali Linux)

Dokumen ini dipakai untuk mengecek apakah **ReconWizard** di environment Kali Linux sudah siap dijalankan atau belum, tanpa memindai target publik.

## Prompt Siap Pakai untuk OpenCode di Kali Linux

Salin dan kirim prompt berikut ke OpenCode di dalam folder proyek Kali Linux Anda:

> Baca `KALI_OPENCODE_CHECKLIST.md`, jalankan semua langkah pengecekan di environment Kali Linux ini secara aman tanpa memindai target publik, lalu isi checklist hasil dan simpulkan apakah tool ini **SIAP DIGUNAKAN**, **SIAP DENGAN CATATAN**, atau **BELUM SIAP DIGUNAKAN** beserta langkah perbaikannya jika ada yang gagal.

---

## 1. Cek Sinkronisasi Repo dan Versi Kode

Jalankan di root proyek ReconWizard:

```bash
git status --short --branch
git log -1 --oneline --decorate
git tag --list --sort=-version:refname | head -n 5
```

Cek apakah fitur terbaru sudah ada di checkout Kali:

```bash
python3 -c "
import pathlib
tests = pathlib.Path('tests/test_core.py').read_text(encoding='utf-8')
js = pathlib.Path('recon_wizard/js_analyzer.py').read_text(encoding='utf-8')
vc = pathlib.Path('recon_wizard/vuln_checks.py').read_text(encoding='utf-8')
rec = pathlib.Path('recon_wizard/recon.py').read_text(encoding='utf-8')
mp = pathlib.Path('main.py').read_text(encoding='utf-8')
print('resume_flags:', '--resume-from' in mp and '--continue-last' in mp)
print('entropy_secret:', 'GENERIC_SECRET_ENTROPY' in js)
print('strict_xss:', 'rwcanary()' in vc)
print('strict_cors:', 'creds.lower() == \"true\"' in vc)
print('nuclei_ratelimit:', '\"-rl\", \"5\"' in rec)
print('test_count:', sum(1 for line in tests.splitlines() if line.startswith('def test_')))
"
```

Catatan:
- Jika hasil masih menampilkan `False` pada filter false-positive padahal sudah ada di mesin pengembangan (Windows), pastikan perubahan terbaru sudah di-push dan di-pull di Kali, atau disalin ulang tanpa menyalin `.venv` Windows maupun folder `results/`.

---

## 2. Cek Python dan Virtualenv Kali

```bash
which python3
python3 --version
echo "VIRTUAL_ENV=${VIRTUAL_ENV:-tidak_aktif}"
python3 -c "import colorama; print('colorama:', colorama.__version__)"
```

Kriteria lulus:
- Python versi 3.9 atau lebih baru.
- `colorama` bisa di-import tanpa error.
- Jangan memakai `.venv` bawaan Windows.

Jika gagal, jalankan:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## 3. Cek Tool Eksternal dan `PATH`

ReconWizard menjalankan pengecekan tool wajib lewat `recon_wizard/checks.py` (`subfinder`, `httpx` ProjectDiscovery, `waybackurls`, `uro`, `nuclei`).

Jalankan pemeriksaan langsung dari modul proyek:

```bash
export PATH="$PATH:$HOME/go/bin:/usr/local/bin"
PYTHONPATH=. python3 -c "from recon_wizard.checks import check_required_tools, find_httpx; check_required_tools(); print('Resolved httpx:', find_httpx())"
```

Cek versi detail dan tool opsional:

```bash
subfinder -version 2>&1 | head -n 3
which waybackurls || echo "MISSING: waybackurls"
uro --help >/dev/null 2>&1 && echo "OK: uro" || echo "MISSING: uro"
nuclei -version 2>&1 | head -n 5
which katana && katana -version 2>&1 | head -n 3 || echo "OPSIONAL: katana tidak ditemukan (stage katana akan dilewati)"
```

Perhatian khusus untuk `httpx`:
- Di Kali Linux, paket `python3-httpx` atau `pip install httpx` memasang CLI Python bernama `httpx` yang **tidak kompatibel**.
- `find_httpx()` mencari ProjectDiscovery `httpx-toolkit` atau binary Go `httpx` (output `-version` mengandung `projectdiscovery`).

Jika ada tool yang kurang:

```bash
sudo apt update && sudo apt install -y httpx-toolkit
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/tomnomnom/waybackurls@latest
pip install uro
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@v1.1.0
```

Pastikan `$HOME/go/bin` ada di `~/.bashrc` atau `~/.zshrc`:

```bash
grep -q 'go/bin' ~/.bashrc || echo 'export PATH="$PATH:$HOME/go/bin"' >> ~/.bashrc
```

Cek juga template Nuclei tersedia:

```bash
nuclei -silent -tl | head -n 5
```

Jika belum ada template Nuclei:

```bash
nuclei -update-templates
```

---

## 4. Uji Compile, Unit Test, dan CLI Help (Offline & Aman)

```bash
python3 -m compileall -q main.py recon_wizard tests
python3 tests/test_core.py
python3 main.py --help
```

Kriteria lulus:
- `compileall` keluar dengan status `0`.
- `tests/test_core.py` keluar dengan status `0` dan semua test bertanda `ok` (25 test pada versi `v2.1.1` dengan filter false-positive).
- `main.py --help` keluar dengan status `0` dan menampilkan `--resume-from`, `--continue-last`, `--test-url`, `--vuln`, `--deep`, `--probe-rate`, `--exclude`.

---

## 5. Smoke Test Lokal (Tanpa Menyentuh Target Publik)

### 5a. Uji `--test-url` ke Server HTTP Lokal (`127.0.0.1`)

```bash
python3 - <<'PY'
import os, subprocess, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        body = unquote(self.path).encode("utf-8", "replace")
        self.send_response(200)
        if self.headers.get("Origin"):
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

srv = HTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
out_dir = tempfile.mkdtemp(prefix="rw-kali-smoke-")
try:
    url = f"http://127.0.0.1:{srv.server_port}/reflect?q=x"
    p = subprocess.run(
        [sys.executable, "main.py", "--test-url", url, "--vuln", "xss,cors", "--output-dir", out_dir],
        capture_output=True, text=True, timeout=60
    )
    print("EXIT:", p.returncode)
    print(p.stdout)
    if p.stderr:
        print("STDERR:", p.stderr)
    for name in ("vuln_candidates.txt", "findings.txt"):
        fpath = os.path.join(out_dir, name)
        print(name, "exists:", os.path.exists(fpath))
        if os.path.exists(fpath):
            print(open(fpath, encoding="utf-8").read().strip())
finally:
    srv.shutdown()
PY
```

Kriteria lulus:
- Exit code `0`.
- File `vuln_candidates.txt` dan `findings.txt` terbentuk di folder sementara dan berisi temuan uji `xss` dan `cors` dari loopback `127.0.0.1`.

### 5b. Uji Config Resume (`--resume-from` dan `--continue-last`)

```bash
python3 - <<'PY'
import json, os, sys, tempfile

sys.path.insert(0, os.getcwd())
tmp = tempfile.mkdtemp(prefix="rw-kali-resume-")
state_path = os.path.join(tmp, "state.json")
json.dump({
    "config": {
        "target": "example.com", "profile": "fast", "steps": [1, 7],
        "vuln_categories": ["xss"], "vuln_deep": False,
        "with_nuclei": False, "osint": False, "use_katana": False,
        "concurrency": 20, "nuclei_templates": None, "secretfinder_script": None
    },
    "subdomains": True, "running": "httpx"
}, open(state_path, "w", encoding="utf-8"))

from recon_wizard.state import State, load_config
cfg = load_config(tmp)
st = State(state_path, resume=True)
st.reopen_incomplete()
print("config_target:", cfg.get("target"))
print("skip_subdomains:", st.skip("subdomains"))
print("skip_httpx_after_reopen:", st.skip("httpx"))
PY
```

Kriteria lulus:
- `config_target: example.com`
- `skip_subdomains: True`
- `skip_httpx_after_reopen: False`

### 5c. Uji Interaktif `Ctrl+C` (Opsional / Manual di Terminal Kali)

Saat menjalankan scan pada target uji yang sah, tekan `Ctrl+C` sekali saat tahap eksternal (`nuclei`, `katana`, atau `subfinder`) berjalan:
- Muncul prompt: `Interrupted: [c]ontinue scan, [s]kip stage, [p]ause/resume later, [q]uit?`
- Pilih `p`, lalu lanjutkan dengan:
  ```bash
  python3 main.py --resume-from ./results
  ```
- Pastikan proses anak (`nuclei`/`katana`/`subfinder`) benar-benar berhenti dan tidak meninggalkan proses yatim (`ps aux | grep -E 'nuclei|katana|subfinder|httpx'`).

---

## 6. Checklist Kelayakan Pakai

### A. Syarat Wajib (Tool Harus Lulus Semua Item Ini untuk Bisa Dipakai)

- [ ] Python `3.9+` aktif di virtualenv Kali (bukan venv Windows)
- [ ] Paket `colorama` terpasang (`pip install -r requirements.txt`)
- [ ] `subfinder` ditemukan di `PATH`
- [ ] `httpx` ProjectDiscovery (`httpx-toolkit` / Go `httpx`) terdeteksi oleh `find_httpx()`
- [ ] `waybackurls` ditemukan di `PATH`
- [ ] `uro` ditemukan di `PATH`
- [ ] `nuclei` ditemukan di `PATH` dan template tersedia
- [ ] `python3 -m compileall -q main.py recon_wizard tests` exit `0`
- [ ] `python3 tests/test_core.py` seluruh test `ok`
- [ ] `python3 main.py --help` exit `0`

### B. Fitur Tambahan & Verifikasi Runtime

- [ ] Versi kode terbaru sudah sinkron (`--resume-from`, `--continue-last`, filter false-positive)
- [ ] Smoke test `--test-url` ke `127.0.0.1` menghasilkan `vuln_candidates.txt` dan `findings.txt`
- [ ] Uji `State` resume (`skip_subdomains: True`, `skip_httpx_after_reopen: False`) lulus
- [ ] `katana` tersedia (`v1.1.0` disarankan), atau operator siap memakai `--no-katana`
- [ ] `SecretFinder.py` tersedia jika ingin `-sf`, atau memakai built-in JS analyzer
- [ ] Uji interaktif `Ctrl+C` (`c`/`s`/`p`/`q`) dan `--resume-from` terverifikasi di terminal Kali

---

## 7. Keputusan Akhir

Isi hasil akhir berdasarkan checklist di atas:

- **Status:** `[ ] SIAP DIGUNAKAN` / `[ ] SIAP DENGAN CATATAN` / `[ ] BELUM SIAP DIGUNAKAN`
- **Aturan Penilaian:**
  - **SIAP DIGUNAKAN:** Semua item di bagian **A** dan **B** lulus.
  - **SIAP DENGAN CATATAN:** Semua item di bagian **A** lulus, tetapi ada item opsional di bagian **B** yang belum terpasang/terverifikasi (misalnya `katana` belum ada atau fitur `Ctrl+C` belum diuji langsung di terminal).
  - **BELUM SIAP DIGUNAKAN:** Ada minimal satu item di bagian **A** yang gagal. Perbaiki bagian yang gagal terlebih dahulu sebelum dipakai untuk scan nyata.
- **Ringkasan Kegagalan / Catatan (jika ada):**
  - ...
