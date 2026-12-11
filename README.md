# Mitigasi BGP Hijacking Berbasis LLM Lokal & eBPF (Containerlab)

Sistem mitigasi BGP Hijacking otonom berbasis **LLM lokal (Ollama)** dan **filter kernel Linux (`eBPF/XDP` & `TC`)** yang disimulasikan di **Containerlab (FRRouting)**.

Repositori ini mencakup dua lapisan utama:
1. **Prototipe Operasional (`bgp-lab`)** — agen `runner.py` dan harness `test.py` dengan topologi dasar 3-AS.
2. **Suite Eksperimen Tugas Akhir** — dataset 60 skenario non-bocor (`scenarios_research.json`), benchmark multi-model LLM gratis & ablasi prompt, 5 varian penanganan BGP di kernel (`xdp_lpm`, `xdp_bgp_ctrl`, `tc_lpm`, `xdp_recompile`, `iptables`), generator topologi skala `N = 3, 4, 6, 8, 12` AS, serta generator grafik/tabel presentasi (`PNG`, `SVG`, `Markdown`, `LaTeX`).

---

## Arsitektur Sistem

```
      +---------------------+               +---------------------+
      |   Victim AS (100)   |               |  Attacker AS (666)  |
      | Announce 10.100.0/16|               | Hijack 10.100.1/24  |
      +----------+----------+               +----------+----------+
                 |                                     |
                 +------------------+------------------+
                                    |
                         +----------v----------+
                         |  Transit ISP AS200  | <-- Data-Plane (xdp_lpm / tc_lpm / iptables)
                         |  (Protector Node)   | <-- Control-Plane TCP/179 (xdp_bgp_ctrl)
                         +----------+----------+
                                    |
          +-------------------------v-------------------------+
          |        Telemetry -> LLM Triage -> Kernel BPF      |
          |  1. FRR RIB/FIB, BMP, atau Syslog Feed            |
          |  2. Ollama LLM (standard vs policy_aware ROA)     |
          |  3. eBPF LPM Trie / BGP Parser / TC / XDP / Rule  |
          +---------------------------------------------------+
```

### Variasi Penanganan BGP di Kernel (`ebpf/`)

| Metode | Lokasi Hook | Mekanisme Kerja | Kelebihan untuk Analisis |
|---|---|---|---|
| `xdp_lpm` | XDP (`xdpgeneric`) sisi transit | Program dikompilasi **1x** dengan `BPF_MAP_TYPE_LPM_TRIE` + `PERCPU_ARRAY` counter; prefix diperbarui via `bpftool`. | Tanpa latensi kompilasi `clang` saat serangan; ada counter paket/byte kernel. |
| `xdp_bgp_ctrl` | XDP sisi peering penyerang | Mem-parsing header BGP (TCP port `179`, marker `0xFF` 16-byte, `Type`: `OPEN`/`UPDATE`/`KEEPALIVE`) dan memblokir `UPDATE` dari peer nakal. | Proteksi **control-plane**; menjaga konektivitas subnet korban tetap hidup. |
| `tc_lpm` | TC `clsact` ingress | `SEC("tc")` dengan `LPM_TRIE` dan per-CPU counter (`TC_ACT_SHOT`). | Pembanding hook TC vs XDP. |
| `xdp_recompile` | XDP (`ebpf_template.c`) | Substitusi makro C + kompilasi `clang` ulang tiap kejadian serangan. | Baseline prototipe awal (mengukur overhead kompilasi). |
| `iptables` | Netfilter `FORWARD` | Aturan `iptables -I FORWARD ... -j DROP`. | Baseline userspace/netfilter konvensional. |

---

## Daftar Dependensi & Instalasi

### Status Lingkungan Host Saat Ini (Hasil Pengecekan)
Pada host Ubuntu 24.04 ini:
- **Sudah tersedia**: `containerlab`/`clab`, `docker`, `clang`, `llvm-strip`, `bpftool`, `ollama` (model `qwen2.5-coder:1.5b` sudah terunduh), Python `3.12` + `requests`.
- **Perlu diinstal sebelum eksperimen lengkap**: **`iperf3`** (untuk trafik live `test_research.py` dan `scale_lab.py`), **`matplotlib`** (untuk grafik PNG/SVG), serta **model LLM Ollama tambahan** jika ingin membandingkan beberapa model.

### 1. Dependensi Sistem Operasi, eBPF, & Pengukuran Trafik

```bash
sudo apt update
sudo apt install -y \
  clang llvm gcc libbpf-dev linux-headers-$(uname -r) linux-libc-dev \
  bpftool iproute2 util-linux iptables iperf3 iputils-ping \
  python3 python3-venv python3-pip curl
```

> Catatan: Pada kernel baru Ubuntu, jika `bpftool` berasal dari paket kernel tools, gunakan `linux-tools-common linux-tools-$(uname -r)` apabila paket `bpftool` terpisah tidak ditemukan. Pastikan `which bpftool clang iperf3` semuanya berhasil.

### 2. Containerlab & Docker Engine

```bash
bash -c "$(curl -sL https://get.containerlab.dev)"
```

Pastikan Docker Engine berjalan di Linux/WSL distro yang sama (bukan Docker Desktop yang berbeda PID namespace), dan tarik image FRRouting:

```bash
docker pull frrouting/frr:v8.4.1
```

### 3. Ollama & Model LLM Gratis (Ringan untuk CPU)

Instal Ollama jika belum ada, lalu pastikan service aktif (`ollama serve` atau `sudo systemctl status ollama`):

```bash
curl -fsSL https://ollama.com/install.sh | sh
```

Untuk mesin **CPU-only (~8.7 GiB RAM bebas)**, gunakan preset ringan (`cpu-light`):

```bash
ollama pull qwen2.5:0.5b
ollama pull qwen2.5-coder:1.5b
ollama pull llama3.2:1b
ollama pull gemma3:1b
```

Opsional (model 3B / reasoning — lebih lambat di CPU, bagus untuk perbandingan akurasi vs latensi):

```bash
ollama pull qwen2.5-coder:3b
ollama pull llama3.2:3b
ollama pull deepseek-r1:1.5b
```

### 4. Environment Python & Paket Grafik

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 -m pip install -r experiments/requirements.txt
```

Isi dependensi Python:
- [requirements.txt](requirements.txt): `requests==2.34.2`
- [experiments/requirements.txt](experiments/requirements.txt): `-r ../requirements.txt` dan `matplotlib>=3.7,<4`

---

## Struktur File Proyek

| File / Direktori | Peran | Deskripsi |
|---|---|---|
| `runner.py` | **Agen Operasional** | Menerima telemetri live (`--monitor`, stdin, atau teks/file), memanggil Ollama (`standard` / `policy_aware`), dan memasang XDP. |
| `topology.clab.yml` & `configs/` | **Lab Dasar 3-AS** | Topologi awal `bgp-lab` (`AS100`, `AS200`, `AS300`) beserta konfigurasi FRR. |
| `test.py` & `scenarios.json` | **Harness Prototipe** | Pengujian cepat `--dry-run` dan injeksi `--live` untuk 3 skenario dasar. |
| `ebpf_template.c` | **Template XDP Lama** | Kode C XDP berbasis makro yang dikompilasi ulang per kejadian (`xdp_recompile`). |
| `ebpf/xdp_lpm_filter.c` | **eBPF LPM Trie** | Filter XDP pre-compiled berbasis `BPF_MAP_TYPE_LPM_TRIE` + counter per-CPU. |
| `ebpf/xdp_bgp_parser.c` | **eBPF Parser BGP** | Inspeksi paket TCP/179 & header BGP 19-byte + blokir `UPDATE` dari peer nakal. |
| `ebpf/tc_lpm_filter.c` | **eBPF TC LPM** | Varian `SEC("tc")` `clsact` ingress untuk perbandingan hook TC vs XDP. |
| `ebpf/manager.py` | **Manajer BPF** | Kompilasi, load/pin via `bpftool`, update map LPM/peer, dan pembacaan counter per-CPU. |
| `experiments/generate_dataset.py` | **Generator Dataset** | Menghasilkan 60 skenario non-bocor (`scenarios_research.json`). |
| `experiments/scenarios_research.json` | **Dataset Penelitian** | 30 serangan & 30 trafik normal sulit (TE valid, MOAS valid, withdraw, keepalive) dalam format JSON/BMP/syslog. |
| `experiments/benchmark.py` | **Benchmark LLM** | Evaluasi multi-model & ablasi prompt (`Accuracy`, `Macro-F1`, `FPR`, `Prefix Match`, latensi). |
| `experiments/report.py` | **Ekspor Presentasi** | Menghasilkan `summary_tables.md`, `summary_tables.tex`, dan grafik `.png`/`.svg`. |
| `test_research.py` & `research/README.md` | **Lab Validasi 4-AS** | Eksperimen 4-AS terisolasi (`bgp-research`) untuk perbandingan `xdp` vs `iptables` dengan `iperf3`. |

---

## Panduan Menjalankan Semuanya

### Langkah 1: Verifikasi Offline & Kompilasi eBPF (Tanpa `sudo` / Docker / Ollama)

Pastikan seluruh unit test dan kompilasi seluruh program eBPF (`clang -target bpf`) lulus terlebih dahulu:

```bash
python3 -m unittest \
  experiments.test_benchmark \
  experiments.test_extended \
  research.test_harness \
  research.test_scale -v
```

### Langkah 2: Menjalankan Prototipe Awal (`bgp-lab`, 3-AS)

1. **Dry-run skenario dasar** (hanya butuh Ollama aktif):
   ```bash
   python3 test.py --dry-run
   ```
   Atau skenario spesifik:
   ```bash
   python3 test.py --scenario sub_prefix_hijack_basic --dry-run
   ```

2. **Deploy lab dasar & uji live** (butuh `sudo` dan Docker):
   ```bash
   sudo clab deploy -t topology.clab.yml
   sudo python3 test.py --live
   ```

3. **Menjalankan agen mitigasi secara real-time (`runner.py`)**:
   ```bash
   # Mode monitor container AS200
   sudo python3 runner.py --monitor clab-bgp-lab-AS200

   # Atau mode pipe / satu alert teks
   tail -n 1 /var/log/frr/bgpd.log | sudo python3 runner.py
   sudo python3 runner.py "BGP origin hijack detected! AS300 advertising unauthorized prefix 192.0.2.0/24"
   ```

4. **Bersihkan lab dasar setelah selesai**:
   ```bash
   sudo clab destroy -t topology.clab.yml
   ```

---

### Langkah 3: Eksperimen 1 — Variasi Model LLM Gratis & Ablasi Prompt

1. **Regenerasi dataset (opsional, file `experiments/scenarios_research.json` sudah tersedia)**:
   ```bash
   python3 experiments/generate_dataset.py
   ```

2. **Jalankan benchmark multi-model & dua strategi prompt (`standard` vs `policy_aware`)**:
   ```bash
   python3 experiments/benchmark.py \
     --preset cpu-light \
     --strategies standard policy_aware \
     --scenarios experiments/scenarios_research.json \
     --repeats 3 \
     --notes "Ubuntu 24.04 CPU-only, 8 threads, 15 GiB RAM"
   ```

   Opsi penting:
   - `--models qwen2.5-coder:1.5b llama3.2:1b`: memilih model secara eksplisit.
   - `--preset cpu-3b` atau `--preset reasoning`: membandingkan kelas 3B atau `deepseek-r1:1.5b`.
   - `--warmup 1`: 1 request pemanasan sebelum pengukuran (set `0` jika ingin mengukur cold-start loading model).
   - `--no-charts`: jika menjalankan tanpa `matplotlib`.

   Hasil tersimpan di `experiments/results/<timestamp>/` (`results.json`, `trials.csv`, `summary.csv`, `model_comparison.png/.svg`, `confusion_matrix.png`).

---

### Langkah 4: Eksperimen 2 — Validasi Live 4-AS (`test_research.py`)

Untuk menjalankan benchmark 4-AS standar (`AS100`, `AS200`, `AS300`, `AS666`) membandingkan `xdp` vs `iptables`:

```bash
python3 test_research.py --prepare
sudo clab deploy -t research/lab/topology.clab.yml

# Smoke test 1 repetisi dulu
sudo python3 test_research.py --run --repeats 1 --seconds 5

# Eksperimen penuh (20 repetisi per metode = 40 trial)
sudo python3 test_research.py --run --repeats 20 --seconds 5

# Bersihkan lab
sudo clab destroy -t research/lab/topology.clab.yml
```

---

### Langkah 5: Eksperimen 3 — Variasi Penanganan BGP eBPF & Skala Jumlah AS (`N = 3, 4, 6, 8, 12`)

1. **Generate seluruh topologi skala AS**:
   ```bash
   python3 research/scale_lab.py --prepare --as-counts 3 4 6 8 12
   ```
   File topologi dihasilkan di `research/labs/as_<N>/topology.clab.yml`.

2. **Jalankan satu persatu untuk setiap nilai `N`** (agar RAM/CPU tidak habis karena menjalankan semua lab bersamaan):
   ```bash
   for N in 3 4 6 8 12; do
     sudo clab deploy -t research/labs/as_${N}/topology.clab.yml
     sudo python3 research/scale_lab.py \
       --run \
       --n-as ${N} \
       --methods xdp_lpm xdp_bgp_ctrl tc_lpm xdp_recompile iptables \
       --repeats 5 \
       --seconds 5 \
       --model qwen2.5-coder:1.5b
     sudo clab destroy -t research/labs/as_${N}/topology.clab.yml
   done
   ```

   > Catatan hak akses: Jika menggunakan Python `.venv`, jalankan dengan `sudo ./.venv/bin/python3 ...` agar library `requests` di virtual environment terbaca oleh `root`.

   Hasil tersimpan di `research/results/scale_as<N>_<timestamp>/` (`results.json`, `trials.csv`).

---

### Langkah 6: Generate Grafik & Tabel Siap Presentasi

Setelah Eksperimen 1 dan/atau Eksperimen 3 selesai, gabungkan seluruh hasil menjadi grafik dan tabel Markdown + LaTeX:

```bash
python3 experiments/report.py \
  --llm-results experiments/results \
  --research-results research/results \
  --output experiments/presentation
```

Output di `experiments/presentation/`:
- `summary_tables.md` — tabel perbandingan model LLM, akurasi per subtype skenario, perbandingan 5 metode eBPF/netfilter, dan tabel skala jumlah AS.
- `summary_tables.tex` — tabel LaTeX (`booktabs`) siap tempel ke laporan tugas akhir.
- `llm_pareto.png/.svg` — kurva Akurasi vs Latensi Inferensi antar model & strategi prompt.
- `llm_subtype_heatmap.png/.svg` — heatmap akurasi tiap model per tipe skenario (termasuk hard benign negatives).
- `ebpf_variants_latency.png/.svg` — breakdown waktu `compile`, `attach`, dan `map_update` antar varian eBPF vs `iptables`.
- `as_scaling_curve.png/.svg` — kurva waktu konvergensi BGP terhadap jumlah AS (`N`).

---

## Troubleshooting & Pembersihan

- **Lab gagal cleanup / state container kotor**:
  ```bash
  sudo clab destroy -t topology.clab.yml 2>/dev/null || true
  sudo clab destroy -t research/lab/topology.clab.yml 2>/dev/null || true
  for N in 3 4 6 8 12; do
    sudo clab destroy -t research/labs/as_${N}/topology.clab.yml 2>/dev/null || true
  done
  ```
- **Sisa pin eBPF map di `/sys/fs/bpf`**:
  ```bash
  sudo rm -rf /sys/fs/bpf/bgp_scale_*
  ```
- **Ollama timeout atau lambat di CPU**:
  - Jalankan `ollama serve` terlebih dahulu dan pastikan tidak ada aplikasi berat lain memakan RAM.
  - Uji satu model terlebih dahulu sebelum menjalankan `--preset cpu-light`.
  - Jika memakai `sudo python3`, pastikan `OLLAMA_API` (`http://localhost:11434`) dapat diakses oleh proses `root`.
