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

## Cakupan
- Termasuk: recon pasif dan inventaris permukaan serangan non-intrusif.
- Tidak termasuk: modul eksploitasi aktif dari `0xPugal/One-Liners` (SQLi, XSS, LFI, SSTI, dll.).

## Profil
| Profil | subfinder | katana | JS maks |
|--------|-----------|--------|---------|
| fast | default | tidak | 200 |
| balanced | `-all` | `-d 2` | semua |
| deep | `-all -recursive` | `-d 3` | semua |

## Verifikasi
`python tests/test_core.py` - 8 tes: domain, klasifikasi, scan JS, dedup, shell-injection, OSINT, normalisasi link, resume.

## Belum
- Uji end-to-end dengan tool asli terpasang.
- Opsi `--json-report`.
