# Mitigasi BGP Hijacking dengan eBPF

Proyek ini memuat prototipe mitigasi hijacking BGP yang dijalankan pada lab lokal Containerlab. `runner.py` membaca telemetri BGP, meminta klasifikasi ke model lokal melalui Ollama, lalu dapat memasang filter eBPF/XDP. Repo juga berisi harness untuk skenario uji sintetis dan benchmark klasifikasi.

> Seluruh eksperimen di repo ini berjalan pada data sintetis atau lab lokal. Hasilnya bukan bukti bahwa sistem siap digunakan pada jaringan produksi.

## Mulai dari sini

- Ingin memahami komponen dan alur sistem: baca [Peta kode](#peta-kode).
- Ingin menjalankan prototipe Containerlab: ikuti [Lab 3-AS](#lab-containerlab-3-as).
- Ingin mengukur klasifikasi model atau membaca hasil: lihat [Benchmark klasifikasi dan keluaran eksperimen](#benchmark-klasifikasi-dan-keluaran-eksperimen).

## Peta kode

| Berkas/lokasi | Fungsi |
|---|---|
| `runner.py` | Agen utama. Menerima satu alert, berkas/stdin, atau memantau log container; memanggil Ollama untuk klasifikasi dan menyediakan fungsi pemasangan filter. |
| `ebpf_template.c` | Program XDP berbasis makro yang dipakai jalur prototipe lama: parameter prefix dimasukkan saat kompilasi. |
| `ebpf/manager.py` | Pengelola varian eBPF: kompilasi, pemuatan dan pemasangan program, pembaruan map, serta pembacaan statistik. |
| `ebpf/xdp_lpm_filter.c` | Filter XDP IPv4 menggunakan LPM trie dan penghitung paket. |
| `ebpf/xdp_bgp_parser.c` | Parser paket TCP/179 untuk mengenali pesan BGP dan menerapkan aturan peer. |
| `ebpf/tc_lpm_filter.c` | Filter TC ingress berbasis LPM trie sebagai pembanding hook XDP. |
| `topology.clab.yml` | Topologi Containerlab tiga router FRR: AS100 (korban), AS200 (transit), AS300 (peer/penyerang simulasi). |
| `configs/AS*/` | Konfigurasi FRR dan daemon untuk masing-masing AS pada topologi tersebut. |
| `test.py` | Harness prototipe. `--dry-run` menjalankan alur tanpa injeksi rute; `--live` menggunakan perintah FRR yang disimpan dalam skenario. |
| `test_research.py` | Harness eksperimen live empat AS; saat `--prepare` membuat lab terpisah di `research/lab/`, lalu membandingkan XDP dan iptables. |
| `scenarios.json` | Tiga input skenario prototipe, berisi label yang diharapkan, telemetri sintetis, dan perintah injeksi/withdraw untuk skenario live. |
| `experiments/generate_dataset.py` | Generator deterministik dataset benchmark 60 skenario; menulis ulang `experiments/scenarios_research.json`. |
| `experiments/scenarios_research.json` | Dataset benchmark yang dihasilkan: 30 serangan dan 30 kejadian benign dalam format JSON RIB, teks BMP, dan syslog. Nama `research` pada berkas ini adalah nama historis dataset. |
| `experiments/benchmark.py` | Mengirim telemetri skenario ke fungsi triase di `runner.py`, menghitung metrik, dan menyimpan hasil per percobaan. Tidak memasang filter atau menginjeksikan rute. |
| `experiments/report.py` | Menggabungkan hasil benchmark LLM dan berkas hasil eksperimen metode eBPF yang diberikan pengguna menjadi tabel/grafik presentasi. |
| `experiments/test_benchmark.py`, `experiments/test_extended.py` | Pengujian unit offline untuk generator, metrik benchmark, dan ekspor laporan. |

### Alur prototipe

1. `test.py` atau `runner.py` mengambil teks telemetri.
2. `runner.py` mengirim prompt ke Ollama lokal dan memvalidasi/mengolah respons.
3. Pada jalur mitigasi, prefix yang dipilih diteruskan ke mekanisme filter. Prototipe `runner.py` memakai `ebpf_template.c`; `ebpf/manager.py` menyediakan jalur terpisah untuk varian precompiled dan TC.

Benchmark `experiments/benchmark.py` hanya mengukur langkah klasifikasi. Ia tidak menguji propagasi BGP, keberhasilan pemasangan filter, atau throughput jaringan.

## Prasyarat

Untuk benchmark klasifikasi diperlukan Python 3, Ollama yang aktif, model yang sudah diunduh, serta paket `requests`. Grafik membutuhkan `matplotlib`.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -r experiments/requirements.txt
ollama pull qwen2.5-coder:1.5b
```

Untuk lab Containerlab/eBPF, host Linux juga memerlukan Docker, Containerlab, FRR image, `clang`, `bpftool`, `iproute2`, `iptables`, hak akses yang sesuai, dan dukungan eBPF dari kernel. Pastikan Ollama dapat dijangkau dari lingkungan tempat Python dijalankan.

## Lab Containerlab 3-AS

Deploy topologi:

```bash
sudo clab deploy -t topology.clab.yml
```

Jalankan skenario sintetis tanpa injeksi rute:

```bash
python3 test.py --dry-run
```

Jalankan pengujian live setelah lab aktif (perintah live pada `scenarios.json` mengubah konfigurasi FRR):

```bash
sudo python3 test.py --live
```

Untuk menjalankan agen pada log container AS200 atau satu alert:

```bash
sudo python3 runner.py --monitor clab-bgp-lab-AS200
python3 runner.py "BGP UPDATE: prefix 10.100.1.0/24, origin AS300"
```

Hentikan lab setelah selesai:

```bash
sudo clab destroy -t topology.clab.yml
```

## Benchmark klasifikasi dan keluaran eksperimen

`experiments/benchmark.py` adalah perintah utama untuk menghasilkan seluruh keluaran benchmark: keputusan per percobaan, ringkasan metrik, dan grafik. Benchmark memakai fungsi triase dari `runner.py`, tetapi tidak memasang filter eBPF atau menginjeksikan rute.

Dataset sudah tersedia. Untuk membuat ulang dataset 60 contoh secara deterministik:

```bash
python3 experiments/generate_dataset.py
```

Perintah penuh untuk menjalankan perbandingan semua model dan strategi:

```bash
python3 experiments/benchmark.py \
  --models qwen2.5:0.5b qwen2.5-coder:1.5b llama3.2:1b gemma3:1b deepseek-r1:1.5b \
  --strategies standard policy_aware \
  --scenarios experiments/scenarios_research.json \
  --repeats 3
```

Satu run penuh dari perintah tersebut mencakup 5 model kali 2 strategi kali 60 skenario kali 3 pengulangan, yaitu 1.800 percobaan, di luar permintaan warmup. Data yang menjadi sumber keluaran presentasi saat ini disimpan dalam dua folder: `experiments/results/cpu-light-model/` (empat model CPU ringan, selesai) dan `experiments/results/deepseek-model/` (Untuk percobaan model DeepSeek, hanya beberapa skenario policy aware yang disampel karena jika seluruhnya terlalu lama dalam waktu eksperimen, dan waktu eksperimen tidak cukup sebelumnya sesuai batas hardware percobaan, sehingga total terdapat 1.658 percobaan. Menjalankan perintah penuh membuat folder bertanggal baru.

Semua tag model yang dipakai harus sudah tersedia di Ollama. `--repeats` menghitung pengulangan untuk setiap skenario, model, dan strategi. Nilai bawaan adalah 20; satu permintaan pemanasan per model tidak dihitung sebagai percobaan terukur. Skenario diacak dengan seed bawaan 42 dan model berjalan berurutan. Opsi penting: `--warmup 0` memasukkan pemuatan awal model ke pengukuran, `--preset cpu-light|cpu-3b|reasoning` memilih kumpulan model, `--output PATH` mengubah direktori hasil, dan `--no-charts` melewati pembuatan grafik. Untuk preset, unduh semua model terkait terlebih dahulu.

Input benchmark terdiri dari:

- `experiments/scenarios_research.json`: label benar, jenis/subjenis dan tingkat kesulitan skenario, format telemetri, serta isi telemetri sintetis. Generatornya ada di `experiments/generate_dataset.py`.
- Tag model Ollama, strategi prompt (`standard` atau `policy_aware`), jumlah pengulangan, seed pengacakan, dan catatan mesin yang diberikan lewat argumen CLI.

Setiap eksekusi benchmark membuat folder bertanggal di `experiments/results/<waktu-UTC>/`:

| Keluaran | Isi |
|---|---|
| `scenarios.json` | Salinan input skenario yang dipakai; gunakan bersama hash dalam metadata untuk mengidentifikasi dataset. |
| `results.json` | Metadata mesin/parameter, keputusan tiap percobaan, error, latensi, dan ringkasan metrik. |
| `trials.csv` | Satu baris per percobaan, untuk inspeksi atau analisis spreadsheet. Error tetap dicatat dan dihitung sebagai klasifikasi salah. |
| `summary.csv` | Ringkasan per model dan strategi: akurasi, precision/recall/F1, false-positive rate, kecocokan prefix, serta median/minimum/maksimum latensi. |
| `model_comparison.png/.svg`, `confusion_matrix.png` | Visualisasi hasil klasifikasi dan latensi jika `matplotlib` tersedia. |

`results.json` menyimpan metadata run, keputusan/error tiap percobaan, latensi, dan ringkasan. `trials.csv` berisi data mentah per percobaan; error tetap masuk penyebut akurasi sebagai prediksi salah. `summary.csv` memuat akurasi klasifikasi dan tipe, kecocokan prefix serangan, precision, recall, F1, false-positive rate, valid decision rate, serta rentang latensi.

`valid_decision_rate` mengukur respons yang lolos validasi struktur dan konsistensi, bukan validitas JSON mentah saja. Latensi mencakup panggilan triase end-to-end melalui HTTP, parsing, dan pemrosesan di `runner.py`; angka tersebut bukan waktu inferensi model murni. Data pengulangan mengukur variasi pada dataset yang sama, bukan menambah keragaman skenario.

`classification_accuracy` menghitung semua percobaan dan memasukkan error sebagai salah. `attack_prefix_accuracy` membandingkan prefix IPv4 yang dinormalisasi dan hanya menghitung skenario serangan. Matriks kebingungan mengecualikan respons error; jumlah error ditampilkan terpisah. Latensi ringkasan hanya memakai keputusan valid.

Grafik satu run dapat dibuat ulang tanpa Ollama:

```bash
python3 experiments/benchmark.py --report experiments/results/NAMA_RUN/results.json
```

`experiments/presentation/` berisi berkas presentasi yang sudah tersimpan di repo, bukan jaminan hasil terbaru. Untuk membuat ringkasan presentasi dari hasil yang dipilih:

```bash
python3 experiments/report.py --llm-results experiments/results --output experiments/presentation
```

Tabel/grafik yang dibuat adalah olahan dari input yang diberikan. Berkas presentasi historis tidak otomatis berubah ketika benchmark dijalankan. Laporan metode eBPF memerlukan hasil eksperimen eBPF sebagai input dan tidak dihasilkan oleh benchmark klasifikasi.

Harness empat AS memerlukan `iperf3` dan tool eBPF di host. Siapkan lab, deploy, jalankan satu repetisi, lalu bersihkan:

```bash
python3 test_research.py --prepare
sudo clab deploy -t research/lab/topology.clab.yml
sudo python3 test_research.py --run --repeats 1 --seconds 5
sudo clab destroy -t research/lab/topology.clab.yml
```

Hasil eksperimen disimpan di `research/results/`. Direktori lab dan hasil dibangkitkan saat dijalankan.

## Batas interpretasi

Label dan telemetri benchmark bersifat sintetis. Hasil mengukur klasifikasi alert dan ekstraksi prefix dengan pemrosesan respons `runner.py`; hasil tidak membuktikan deteksi anomali BGP mandiri, containment paket, pemulihan rute, keberhasilan verifier eBPF, atau performa trafik. Pengulangan dataset tetap juga tidak cukup untuk menyimpulkan P99 atau generalisasi ke jaringan produksi.

