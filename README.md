# Laporan Praktikum Modul 6 (Pertemuan 12 - Lab 7): DevSecOps Security Scanning Gates

Mata Kuliah DevOps (MK40), S1 Teknologi Informasi, UNDIKNAS.
Studi kasus: **Campus Event & Seminar Registration Gateway** (`campus-event-gateway`, Python 3.12 / FastAPI).

## 1. Identitas Praktikan dan Repositori Audit

| Komponen | Isi |
| --- | --- |
| Nama Lengkap & NIM | Mochammad Akmal Anfal / 42430041 |
| Akun GitHub | akmalanfal81-oss |
| Tautan Repositori DevSecOps | https://github.com/akmalanfal81-oss/campus-event-gateway |
| Instrumen Security Gate | Gitleaks v8 (Secret Detection), Trivy FS + Semgrep (SAST dan Misconfig), Trivy Image (Container Image Scan) |
| Workflow | `.github/workflows/devsecops.yml` (tiga job: Gate 1, Gate 2, Gate 3) |
| Lingkungan kerja | WSL2 Ubuntu di VS Code, Docker Engine, GitHub Actions `ubuntu-latest` |

Alur pipeline: setiap `push` dan `pull_request` ke `main` menjalankan tiga gerbang. Gate 1 memindai seluruh riwayat commit dengan Gitleaks (`fetch-depth: 0`). Gate 2 menjalankan Trivy filesystem (`vuln,misconfig`) dan Semgrep SAST pada `app/`. Gate 3 membangun image lalu memindainya dengan Trivy (`HIGH,CRITICAL`, `exit-code: 1`) dan mengekspor laporan JSON dan SARIF. Branch protection (ruleset `protect-main`) mewajibkan ketiga gerbang hijau sebelum merge.

## 2. Analisis Konseptual DevSecOps dan Troubleshooting

### 2.1 Konsep Shift-Left Security

Mendeteksi CVE dan kebocoran token pada tahap Pull Request jauh lebih murah daripada menemukannya di server produksi. Pada tahap PR, rahasia baru berada di satu cabang dan satu commit, sehingga cukup dihapus dan diganti. Setelah masuk produksi, rahasia yang bocor harus dianggap sudah terpapar: kunci harus dicabut dan diganti, sistem diaudit, dan riwayat Git tetap menyimpan nilainya. Hal yang sama berlaku untuk CVE pada base image: memperbarui versi sebelum rilis hanya menyentuh `Dockerfile`, sedangkan di produksi perbaikan memerlukan rilis darurat dan risiko downtime.

Pada praktikum ini ketiga gerbang terbukti bekerja di tahap PR. Kunci tiruan AWS pada Skenario A ditolak Gitleaks (SC-02), image `python:3.8.5-buster` ditolak Trivy (SC-03), dan token kustom `UNDIKNAS-SEC-...` serta `shell=True` ditolak Gitleaks dan Semgrep (SC-05). Pelajaran tambahan: pada Skenario A, PR sempat ter-merge dalam keadaan merah karena belum ada branch protection (lihat bagian 4), sehingga gerbang yang hanya "memperingatkan" belum cukup tanpa aturan yang menolak merge.

### 2.2 Analisis Klasifikasi CVSS (HIGH vs CRITICAL)

CVSS v3.1 mengelompokkan skor 0,1 sampai 3,9 sebagai LOW, 4,0 sampai 6,9 sebagai MEDIUM, 7,0 sampai 8,9 sebagai HIGH, dan 9,0 sampai 10,0 sebagai CRITICAL. Gerbang ini memblokir HIGH dan CRITICAL karena keduanya umumnya dapat dieksploitasi dari jaringan dengan dampak besar terhadap kerahasiaan, integritas, atau ketersediaan.

Temuan pada image `python:3.8.5-buster` (Skenario B, SC-03):

- Trivy mendeteksi OS `debian 10.5` dan memperingatkan: *"This OS version is no longer supported by the distribution"* dan *"The vulnerability detection may be insufficient because security updates are not provided"*. Artinya base image sudah EOL: tidak ada lagi pembaruan keamanan resmi, dan cakupan pemindaian pun tidak lengkap.
- Temuan HIGH/CRITICAL pada image tersebut sangat banyak: tabel CVE pada log Gate 3 melewati 5.000 baris (lihat SC-03 dan `trivy-image-report.json`), sehingga gerbang berhenti dengan `exit code 1`. Daftar CVE mencakup paket OS dan pustaka Python, misalnya `starlette 0.38.6` (CVE-2024-47874, CVE-2026-48818, CVE-2026-54283), `setuptools` (CVE-2025-47273), dan `wheel` (CVE-2022-40898).

Mitigasi yang diterapkan dengan migrasi ke `python:3.12-slim`:

1. Base image modern dan masih didukung (Debian 13), sehingga mendapat pembaruan keamanan.
2. Varian `slim` memperkecil permukaan serangan (lebih sedikit paket).
3. Menambah `apt-get update && apt-get upgrade -y` agar paket OS ter-patch saat build.
4. Menaikkan `fastapi` dari 0.115.0 ke 0.168.1 yang menarik `starlette 1.10.0` (versi yang sudah memperbaiki tiga CVE di atas).
5. Menjalankan proses sebagai pengguna non-root (`USER appuser`).

Catatan penting dari praktikum: bahkan image `python:3.12-slim` dengan dependensi dari modul (`fastapi==0.115.0`) menghasilkan **11 temuan HIGH, 0 CRITICAL** pada Trivy Image (8 paket Debian 13.8 dan 3 CVE `starlette 0.38.6`) karena CVE baru terbit setelah modul ditulis. Setelah perbaikan di atas, hasilnya **0 HIGH / 0 CRITICAL** (SC-01 dan SC-04). Ini menunjukkan bahwa pemindaian harus berjalan terus-menerus, bukan sekali.

### 2.3 Jawaban 3 Kasus Troubleshooting (Tahap 4)

**Kasus 1: Gitleaks gagal mendeteksi secret pada commit sebelumnya dalam satu PR karena lupa `fetch-depth: 0`.**
`actions/checkout@v4` secara bawaan hanya mengambil satu commit terakhir (shallow clone, `fetch-depth: 1`). Gitleaks bekerja dengan menjalankan `git log -p` pada rentang commit; bila riwayat tidak tersedia, commit lama yang memuat rahasia tidak ada di repositori runner, sehingga tidak terpindai. Dengan `fetch-depth: 0`, seluruh riwayat diambil dan setiap commit pada PR diperiksa. Menghapus kunci pada commit baru juga tidak menghapusnya dari riwayat: pada praktikum ini, PR yang memuat commit berisi token kustom tetap ditandai merah walaupun barisnya nanti dihapus, sehingga remediasi harus berupa PR baru, dan kunci asli harus dicabut. Kami juga menemui kasus tepi: pada push pertama (commit akar tanpa induk), `gitleaks-action` gagal dengan `unknown revision 2c0ae22^` karena rentang `commit^..commit` tidak valid untuk commit pertama; push berikutnya berjalan normal.

**Kasus 2: laporan JSON/SARIF hilang saat pemindaian gagal, mengapa `upload-artifact` dan `upload-sarif` perlu `if: always()`.**
Setiap langkah GitHub Actions secara bawaan memakai `if: success()`: bila langkah sebelumnya gagal, langkah berikutnya dilewati. Karena Trivy sengaja mengembalikan `exit-code: '1'` ketika menemukan HIGH/CRITICAL, langkah pengunggahan akan dilewati dan laporan audit justru hilang tepat ketika paling dibutuhkan. Dengan `if: always()`, langkah *Archive Trivy Image Audit Reports* dan *Upload SARIF to GitHub Security* tetap berjalan walaupun gerbang gagal. Terbukti pada run Skenario B: Gate 3 merah, namun artefak `trivy-image-audit-artifacts` tetap terunggah (langkah arsip berstatus sukses setelah langkah Trivy gagal).

**Kasus 3: mencegah bypass manual oleh pengembang dengan Branch Protection Rules.**
Dengan Ruleset `protect-main` (Settings > Rules > Rulesets) pada branch `main`: status *Active*, *Bypass list* dikosongkan, wajib melalui Pull Request, wajib lulus tiga *status checks* (`Gate 1 - Secret Detection (Gitleaks)`, `Gate 2 - SAST & Misconfig Scan (Trivy FS)`, `Gate 3 - Container Image CVE Gate (Trivy)`), wajib *up to date* sebelum merge, dan *force push* diblokir. Akibatnya tombol Merge terkunci selama salah satu check merah atau belum selesai, dan pengembang tidak dapat menekan tombol itu. Bukti dari praktikum: sebelum aturan ini aktif, PR simulasi Skenario A (merah) dan PR perbaikannya (checks belum selesai) sempat ter-merge karena tombol Merge masih bisa diklik; setelah aturan aktif, PR Skenario B tidak dapat di-merge sampai Gate 3 hijau. Jangan memakai `continue-on-error: true` pada langkah keamanan karena itu menjadikan gerbang hanya sebagai peringatan.

## 3. Bukti Screenshot dan Logbook Pengujian

| Kode Uji | Skenario Pengujian | Bukti Screenshot | Indikator Verifikasi | Status |
| --- | --- | --- | --- | --- |
| SEC-01 | Pemindaian lokal Gitleaks dan Trivy Image `v1.0.0` | `docs/screenshots/sc01-tahap1-local-trivy-gitleaks.png` | 0 secret bocor dan 0 CVE HIGH/CRITICAL pada image produksi (setelah perbaikan dependensi) | PASS |
| SEC-02 | Injeksi mock secret AWS (`AKIA-REDACTED`) pada PR | `docs/screenshots/sc02-tahap3-gitleaks-blocked.png` | Gate 1 Gitleaks gagal (`leaks found: 1`, rule `aws-access-token`) dan PR diblokir | PASS |
| SEC-03 | Base image rentan `python:3.8.5-buster` | `docs/screenshots/sc03-tahap3-trivy-cve-aborted.png` | Gate 3 Trivy gagal (`exit code 1`), daftar CVE HIGH/CRITICAL tampil, laporan JSON diunggah | PASS |
| SEC-04 | Remediasi base image dan ekspor laporan SARIF/JSON | `docs/screenshots/sc04-tahap3-remediated-passed.png` | Ketiga gerbang hijau dan artefak laporan terunggah | PASS |
| SEC-05 | Latihan mandiri: aturan kustom `.gitleaks.toml` dan Semgrep SAST | `docs/screenshots/sc05-tahap5-mandiri-custom-rules.png`, `docs/screenshots/sc05b-tahap5-mandiri-semgrep-blocked.png` | Token `UNDIKNAS-SEC-*` terdeteksi (Gate 1) dan `shell=True` terdeteksi (Gate 2), PR diblokir | PASS |

Keterangan: PASS berarti perilaku yang diharapkan terbukti. Untuk SEC-02, SEC-03, dan SEC-05, "PASS" berarti gerbang berhasil **memblokir** pelanggaran yang disimulasikan.

### SEC-01: pemindaian lokal
![SC-01](docs/screenshots/sc01-tahap1-local-trivy-gitleaks.png)

### SEC-02: Gitleaks memblokir mock secret
![SC-02](docs/screenshots/sc02-tahap3-gitleaks-blocked.png)

### SEC-03: Trivy menolak base image rentan
![SC-03](docs/screenshots/sc03-tahap3-trivy-cve-aborted.png)

### SEC-04: remediasi, gerbang kembali hijau
![SC-04](docs/screenshots/sc04-tahap3-remediated-passed.png)

### SEC-05: aturan kustom Gitleaks dan Semgrep
![SC-05 Gitleaks](docs/screenshots/sc05-tahap5-mandiri-custom-rules.png)
![SC-05 Semgrep](docs/screenshots/sc05b-tahap5-mandiri-semgrep-blocked.png)

### Bukti tambahan: penutupan PR dan sinkronisasi

SC-06: run #15 pada PR #6, ketiga gerbang hijau dan 3 artefak terunggah.
![SC-06](docs/screenshots/sc06-pr6-run15-gates-hijau.png)

SC-07: PR #6 (laporan) ter-merge setelah 4 checks lulus.
![SC-07](docs/screenshots/sc07-pr6-merged.png)

SC-08: PR #5 (simulasi pelanggaran Latihan Mandiri) berstatus Closed, tidak di-merge.
![SC-08](docs/screenshots/sc08-pr5-closed-tanpa-merge.png)

SC-09: branch `main` lokal disinkronkan (`git pull`, fast-forward ke `aedfa74`).
![SC-09](docs/screenshots/sc09-sinkronisasi-main-lokal.png)

## 4. Riwayat Pull Request

| PR | Isi | Hasil gerbang | Status akhir |
| --- | --- | --- | --- |
| #1 | Simulasi mock secret AWS (Skenario A) | Gate 1 merah, Gate 3 merah (secret scanner Trivy menemukan kunci yang sama di dalam image) | Ter-merge karena belum ada branch protection (kelalaian, dikoreksi) |
| #2 | Remediasi: hapus mock secret | Hijau (diverifikasi pada run PR) | Merge |
| #3 | Skenario B: base image rentan, lalu remediasi dan langkah tabel CVE di log Gate 3 | Gate 3 merah, setelah remediasi hijau | Merge setelah hijau |
| #4 | Aturan kustom Gitleaks dan gerbang Semgrep | Hijau | Merge |
| #5 | Simulasi token kustom dan `shell=True` | Gate 1 merah, Gate 2 merah | Ditutup tanpa merge |
| #6 | Laporan ini (`README.md`) dan bukti screenshot SC-02 s.d. SC-05 | Commit pertama: Gate 1 merah (kunci tiruan tertulis di README, 2 temuan). Setelah commit ditulis ulang tanpa kunci: Gate 1, 2, 3 hijau (run #15) | Squash and merge |

## 5. Penyimpangan dari Modul dan Catatan Jujur

1. **`trivy-action@0.28.0` tidak lagi tersedia.** Setelah insiden supply-chain pada Maret 2026 (tag dibajak lalu dihapus), workflow gagal dengan `Unable to resolve action`. Diganti ke `aquasecurity/trivy-action@v0.36.0` (rilis immutable). Praktik baik: pin ke versi immutable atau SHA commit.
2. **Kunci contoh modul dikecualikan Gitleaks.** `AKIAIOSFODNN7EXAMPLE` (kunci contoh dokumentasi AWS) dilewati karena berakhiran `EXAMPLE` (`no leaks found`). Diganti kunci tiruan berformat sama, `AKIA-REDACTED`, yang terdeteksi aturan `aws-access-token`.
3. **Dependensi dan Dockerfile diperbarui dari versi modul.** `fastapi==0.115.0` ditarik `starlette 0.38.6` (3 CVE HIGH) dan `python:3.12-slim` memiliki paket Debian yang belum ter-patch (8 CVE HIGH). Perbaikan: `fastapi==0.168.1` dan `apt-get upgrade -y` di Dockerfile. Pada Skenario B, keduanya dikembalikan ke bentuk asli modul karena Debian Buster (EOL) dan Python 3.8 tidak kompatibel dengan perbaikan tersebut.
4. **Langkah tabel CVE ditambahkan di Gate 3** (`Trivy Image Scan (table for log)`) agar daftar CVE tampil di log, karena laporan utama berformat JSON/SARIF. Gate 3 juga memakai `limit-severities-for-sarif: true` agar SARIF tidak memuat temuan di bawah HIGH.
5. **Potongan workflow pada PDF modul terputus** (setelah langkah arsip Gate 2), sehingga bagian Gate 3 disusun mengikuti penjelasan modul (build, Trivy `exit-code: 1`, arsip dan unggah SARIF dengan `if: always()`).
6. **Semgrep** dijalankan lewat `pipx run semgrep --config auto --error app/`, dibatasi ke direktori `app/`. Semgrep dipasang pada Gate 2 yang sama dengan Trivy FS.
7. **Dua PR sempat ter-merge dalam keadaan belum hijau** (#1 dan #2) sebelum ruleset `protect-main` dipasang. Hal ini dicatat apa adanya; sesudah aturan aktif, tidak terjadi lagi.
8. **Gate 3 ikut merah pada Skenario A.** Penyebabnya secret scanner bawaan Trivy yang menemukan kunci tiruan di dalam image. Ini memberi pertahanan berlapis: kebocoran yang sama tertangkap di riwayat Git (Gate 1) dan di dalam artefak image (Gate 3).
9. **Kendala lingkungan (di luar kode):** DNS dan IPv6 pada WSL2 sempat menyebabkan `docker pull` dan `git pull` gagal; diatasi dengan mengatur DNS di `systemd-resolved` dan menonaktifkan IPv6. Peringatan "Node.js 20 is deprecated" pada anotasi Actions bersifat informasi dan tidak memengaruhi hasil.

10. **Gitleaks memblokir laporan sendiri.** Pada PR #6, commit pertama berisi kunci tiruan `AKIA...` yang tertulis lengkap di README (baris tabel SEC-02 dan bagian penyimpangan), sehingga Gate 1 merah (`leaks found: 2`, rule `aws-access-token`). Karena Gitleaks memindai setiap commit pada PR, menghapus kunci lewat commit baru tidak cukup. Commit ditulis ulang (`git reset --soft`, kunci diganti `AKIA-REDACTED`, `git push --force-with-lease` pada branch dokumentasi, bukan `main`), lalu seluruh gerbang hijau. Pelajaran: gerbang ini berlaku juga untuk dokumentasi, dan kunci asli yang pernah ter-commit harus dicabut, bukan hanya dihapus.

## 6. Artefak Audit

Laporan hasil pemindaian terunggah otomatis sebagai artefak GitHub Actions pada setiap run:

- `trivy-image-audit-artifacts`: `trivy-image-report.json` dan `trivy-image-report.sarif`
- `trivy-fs-audit-artifacts`: `trivy-fs-report.json`
- `gitleaks-results.sarif`

Berkas `trivy-image-report.json` yang dilampirkan di LMS diunduh dari artefak run yang hijau.

## 7. Cara Mengulang

```bash
# Pemindaian lokal (Docker)
docker run --rm -v "$(pwd):/repo" zricethezav/gitleaks:latest detect --source="/repo" --verbose
docker run --rm -v "$(pwd):/project" -v trivy-cache:/root/.cache/ aquasec/trivy:latest fs --scanners vuln,misconfig --severity HIGH,CRITICAL /project
docker build --no-cache -t campus-event-gateway:v1.0.0 .
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache/ aquasec/trivy:latest image --severity HIGH,CRITICAL --ignore-unfixed campus-event-gateway:v1.0.0
```