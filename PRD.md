# ReconWizard v2 - PRD (ringkas)

## Tujuan
Orkestrator recon cepat, aman, lintas platform. Tetap Python. Tool berat tetap Go (subfinder, httpx, katana, nuclei).

## Masalah awal
- `shell=True` dengan URL eksternal (command injection).
- Analisis JS serial: satu proses python per URL + `sleep(0.3)`.
- `sys` tidak di-import di `checks.py`; `run_command` selalu `True`.
- Pipa `cat | grep | tee` tidak jalan di Windows.
- Nuclei jalan 4x, dengan prompt interaktif di tengah pipeline.

## Status
| Fase | Isi | Status |
|------|-----|--------|
| 1 | Bug fix, subprocess tanpa shell, validasi domain RFC 1123, input link | Selesai |
| 2 | `classifier.py`, `js_analyzer.py` (paralel, dedup SHA-256) | Selesai |
| 3 | `osint_subs.py` (pasif), katana, `--with-nuclei` | Selesai |
| 4 | `--resume` (`state.py`), profil `fast`/`balanced`/`deep` | Selesai |
| 5 | Step 7: 13 varian (10 probe aman + 3 kategori manual), playbook, `vuln_targets.txt`, `findings.txt`, `--test-url`; korpus loxs (BSD-3), Penetration-List opsional | Selesai |

## Cakupan
- Termasuk: recon pasif dan inventaris permukaan serangan non-intrusif.
- Termasuk: probe native terbatas (xss reflection, HTML injection, SQLi error/boolean, SSTI, LFI, open redirect, CORS, CRLF, OAuth, fingerprint deserialisasi). SSRF, command injection, dan GraphQL hanya diklasifikasikan untuk pengujian manual.
- Termasuk: pemilihan varian (`--vuln` / prompt menu), uji URL langsung (`--test-url`, `--param`), dan rekap `findings.txt` + `vuln_targets.txt`.
- Tidak termasuk: eksekusi otomatis SSRF, command injection, blind XSS, Log4Shell, race, upload, atau eksploit aktif (dalfox/sqlmap). Petunjuk/payload manual tidak dikirim oleh scanner.
- Penetration-List tidak menyatakan lisensi; payload tidak disimpan dalam repo ini. Loader opsional membutuhkan clone lokal dan pemeriksaan syarat penggunaan oleh operator.
- Platform: pengembangan di Windows, runtime target Kali Linux. Pengujian runtime Kali masih perlu dilakukan dari clean checkout.

## Profil
| Profil | subfinder | katana | JS maks |
|--------|-----------|--------|---------|
| fast | default | tidak | 200 |
| balanced | `-all` | `-d 2` | semua |
| deep | `-all -recursive` | `-d 3` | semua |

## Verifikasi
`python tests/test_core.py` - unit dan smoke tests untuk validasi domain, pipeline recon, payload loader, klasifikasi target, serta probe HTTP lokal.

## Belum
- Uji end-to-end dengan tool asli terpasang.
- Opsi `--json-report`.
