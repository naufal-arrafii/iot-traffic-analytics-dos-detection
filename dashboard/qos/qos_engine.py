# -*- coding: utf-8 -*-
"""
qos_engine.py — Mesin perhitungan QoS untuk MINT QoS Analyzer (sejak v7, dipertahankan s/d V11)
================================================================
Developed by Steven Chandra Wijaya — MINT Dashboard + QoS Web Analyzer
Kelompok MINT — IoT Traffic Analytics (PBL: Traffic Generator & Traffic Analyzer)

Rumus dasar mengikuti Laporan Progres QoS kelompok MINT:

  1. Throughput (bps)      = (Total Byte Paket MQTT × 8) / Durasi Paket MQTT (detik)
                             — BARU V13: hanya paket MQTT yang lolos filter Wireshark
                               (default `mqtt`, dapat diubah, mis. mqtt.msgtype == 3)
                               sesuai statistik Wireshark (ukuran frame, bukan payload).
     Throughput (%)        = (Throughput / Alokasi Bandwidth User) × 100%
                             — Persamaan 2, Saskara et al. (2024), JATI Vol. 14
                               No. 1, hlm. 54 (jurnal PDF dilampirkan lokal)
  2. Packet Loss (%)       = ((Paket Dikirim − Paket Diterima) / Paket Dikirim) × 100%
  3. Delay_i (ms)          = (Time_i − Time_(i−1)) × 1000
     Delay Rata-rata       = Jumlah Seluruh Delay_i / Jumlah Data Delay
  4. Jitter_i (ms)         = |Delay_i − Delay_(i−1)|
     Jitter Rata-rata      = Jumlah Seluruh Jitter_i / Jumlah Data Jitter

Kapasitas link (V5, dipertahankan di V6):
  Nilai bandwidth yang dipakai untuk Persamaan 2 berasal dari input manual
  pada halaman Analisis QoS (prioritas tertinggi) atau konfigurasi default
  menu Konfigurasi Jaringan (konfigurasi_jaringan.json). Nilai yang benar-
  benar dipakai disimpan pada setiap hasil analisis (capacity_bps +
  bandwidth_source) sehingga hasil lama tidak berubah bila konfigurasi
  diperbarui. Bila keduanya tidak tersedia, persentase & kategori ditunda
  dengan pemberitahuan — tidak pernah ditebak.

Grafik Analisis Trafik & Porsi Protokol (BARU V6):
  * Grafik Throughput vs Waktu dan Delay vs Waktu memakai pembagian bin
    waktu tetap 2,45 detik (BIN_GRAFIK_S) dari paket pertama hingga terakhir;
    bin terakhir memakai durasi sisa bila capture tidak habis dibagi.
    Throughput interval = (Total byte interval × 8) / durasi interval (Kbps).
    "Delay" pada grafik = rata-rata jeda kedatangan antar paket berurutan
    (inter-arrival time, identik dengan rumus Delay_i aplikasi) per bin —
    BUKAN one-way latency end-to-end.
  * Tabel Porsi Protokol mengelompokkan SETIAP paket tepat satu kali pada
    kategori protokol utamanya (klasifikasi eksklusif — total byte tidak
    pernah terhitung ganda antar lapisan), diurutkan dari byte terbesar.
    Share (%) = (byte protokol / total byte) × 100%; Porsi Bandwidth =
    Share × kapasitas link bila kapasitas tersedia (estimasi, bukan ukuran).
    Nama protokol, jumlah baris, dan isi tabel sepenuhnya mengikuti isi file.

Klasifikasi (V5):
  * Throughput → TABEL 1 jurnal Saskara et al. (2024), hlm. 53:
        Sangat bagus 100% (4) · Bagus 75% (3) · Sedang 50% (2) · Jelek <25% (1)
    Aturan V5 (jujur, tanpa rentang karangan):
        p < 25%           -> Jelek (1)          [kondisi eksplisit Tabel 1]
        25% <= p < 50%    -> BELUM memiliki dasar klasifikasi yang jelas
                             (rentang tidak dijelaskan jurnal & tanpa contoh
                             penerapan — kategori tidak dikarang)
        p == 50%          -> Sedang (2)         [nilai acuan Tabel 1]
        50% <  p <= 75%   -> Bagus (3)          [acuan 75% + contoh penerapan
                             penulis jurnal: 73,93% -> indeks 3, Tabel 5 hlm. 57
                             & Tabel 9 hlm. 59]
        p >  75%          -> Sangat bagus (4)   [contoh penerapan 84,30% ->
                             indeks 4, Tabel 5 hlm. 57 & Tabel 9 hlm. 59]
    — lihat classify_throughput_jurnal.
  * Packet Loss / Delay / Jitter → matriks TIPHON laporan (dipertahankan
    persis, sama dengan Tabel 2 & 4 jurnal), dengan aturan batas terdokumentasi
    — lihat fungsi classify_*:
  Kategori        Indeks  Packet Loss (%)  Delay (ms)  Jitter (ms)
  Sangat Bagus    4       0                <150        0
  Bagus           3       3                150–300     0–75
  Sedang          2       15               300–450     75–125
  Buruk           1       >25              >450        >125

CATATAN METODOLOGI (jujur dan konsisten):
  - Delay yang dihitung adalah inter-arrival time dari SATU sisi capture,
    bukan one-way latency pengirim → penerima.
  - Packet loss dari satu sisi capture hanya ESTIMASI indikator (lost_segment /
    retransmission), bukan pengukuran end-to-end. Mode input manual dikirim/
    diterima disediakan bila angka tersebut diketahui.
  - Baris pertama delay dan dua baris pertama jitter TIDAK memiliki pasangan
    data, sehingga dibiarkan kosong ("tidak dihitung") — tidak pernah diisi
    angka palsu.
"""

import math
import re

try:                                # relative import dalam paket dashboard.qos
    from . import konfigurasi_proyek
    from . import mqtt_filter
except ImportError:                 # mode uji langsung tanpa paket
    import os as _os
    import sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    import konfigurasi_proyek
    import mqtt_filter

# ---------------------------------------------------------------------------
# Matriks TIPHON (persis seperti laporan; JANGAN diubah diam-diam)
# ---------------------------------------------------------------------------
TIPHON_MATRIX = [
    {"kategori": "Sangat Bagus", "indeks": 4, "throughput": ">100", "loss": "0",
     "delay": "<150", "jitter": "0"},
    {"kategori": "Bagus", "indeks": 3, "throughput": "75–100", "loss": "3",
     "delay": "150–300", "jitter": "0–75"},
    {"kategori": "Sedang", "indeks": 2, "throughput": "50–75", "loss": "15",
     "delay": "300–450", "jitter": "75–125"},
    {"kategori": "Buruk", "indeks": 1, "throughput": "<50", "loss": ">25",
     "delay": ">450", "jitter": ">125"},
]

OUT_OF_RANGE = "Di luar rentang matriks laporan"

# Tabel 1 Kategori Throughput — jurnal Saskara et al. (2024), hlm. 53.
# Nilai acuan ditampilkan APA ADANYA (tabel tidak menjelaskan rentang antar nilai).
TABEL1_THROUGHPUT_JURNAL = [
    {"kategori": "Sangat bagus", "indeks": 4, "nilai": "100%"},
    {"kategori": "Bagus", "indeks": 3, "nilai": "75%"},
    {"kategori": "Sedang", "indeks": 2, "nilai": "50%"},
    {"kategori": "Jelek", "indeks": 1, "nilai": "<25%"},
]

# Keterangan sumber throughput (wajib tampil pada hasil; dapat diklik di UI).
REFERENSI_THROUGHPUT = ("Penilaian throughput mengacu pada Tabel 1 (hlm. 53) dan Persamaan 2 "
                        "(hlm. 54) dalam penelitian Saskara et al. (2024), \"Evaluasi Kualitas "
                        "Jaringan Undiksha Harmoni dengan Menggunakan Metode Quality of Service\", "
                        "JATI Volume 14 Nomor 1, hlm. 50–61 (DOI: 10.34010/jati.v14i1.11993).")
# Halaman referensi yang dipakai (wajib tampil pada hasil throughput — V5).
REFERENSI_HALAMAN_THROUGHPUT = ("Saskara et al. (2024), Jurnal JATI Vol. 14 No. 1 — "
                                "Tabel 1 hlm. 53; Persamaan 2 hlm. 54.")
REFERENSI_THROUGHPUT_URL = "/referensi?buka=saskara"   # halaman referensi + PDF viewer lokal

# Status untuk rentang yang tidak dijelaskan jurnal (V5).
STATUS_TANPA_DASAR = "Belum memiliki dasar klasifikasi yang jelas"

# Catatan rentang (ditempel pada hasil throughput yang bukan nilai acuan eksak).
CATATAN_RENTANG_TABEL1 = (
    "Tabel 1 jurnal hanya mencantumkan nilai acuan 100%, 75%, 50%, dan <25% (hlm. 53) tanpa "
    "batas rentang antar nilai yang dijelaskan eksplisit. Pemetaan yang memiliki dasar pada "
    "jurnal: >75% → Sangat bagus dan 50–75% → Bagus (mengikuti penerapan tabel oleh penulis "
    "jurnal sendiri — Tabel 5 hlm. 57 & Tabel 9 hlm. 59: contoh terverifikasi 84,30% → "
    "indeks 4 dan 73,93% → indeks 3). Rentang 25–50% tidak dijelaskan jurnal dan tidak "
    "memiliki contoh penerapan, sehingga diberi status \"Belum memiliki dasar klasifikasi "
    "yang jelas\" — aplikasi tidak membuat batas baru tanpa dasar ilmiah.")

# Rumus resmi per parameter (dipakai UI, CSV ringkasan, dan Excel).
# V15: Delay & Jitter mengikuti persis alur perhitungan file referensi
# 1552(2).csv — Delay = (Time 2 − Time 1) × 1000 dengan Time 2 = timestamp
# paket berikutnya dan Time 1 = timestamp paket sebelumnya; Jitter =
# ABS(Delay 2 − Delay 1) = selisih absolut dua nilai Delay berurutan.
RUMUS_PARAMETER = {
    "throughput": "Throughput (bps) = (Total Byte × 8) / Durasi Pengamatan (detik); "
                  "Persentase Throughput = (Throughput / Alokasi Bandwidth User) × 100% "
                  "(Persamaan 2, Saskara et al. 2024)",
    "loss": "Packet Loss (%) = ((Paket Dikirim − Paket Diterima) / Paket Dikirim) × 100%",
    "delay": "Delay (ms) = (Time 2 − Time 1) × 1000 — Time 2 = timestamp paket "
             "berikutnya, Time 1 = timestamp paket sebelumnya (inter-arrival time); "
             "Total Delay = Σ seluruh Delay valid; "
             "Average Delay = Total Delay / Jumlah sampel Delay valid",
    "jitter": "Jitter (ms) = ABS(Delay 2 − Delay 1) — selisih absolut dua nilai "
              "Delay berurutan; Total Jitter = Σ seluruh Jitter valid; "
              "Average Jitter = Total Jitter / Jumlah sampel Jitter valid",
}

# Label sumber data throughput (2 opsi V15 — mengganti preset filter V13/V14).
TP_MODE_LABELS = {
    "mqtt": "MQTT — Semua Paket MQTT (Default)",
    "all": "Tanpa Filter Paket Data — Semua Paket",
}


def rumus_throughput(mode):
    """Teks rumus throughput sesuai sumber data yang dipilih (V15: 2 opsi)."""
    if mode == "all":
        return ("Throughput (bps) = (Total Byte Semua Paket × 8) / Durasi Pengamatan "
                "(detik) — semua paket yang tertangkap dalam file, tanpa membatasi "
                "protokol; Persentase Throughput = (Throughput / Alokasi Bandwidth "
                "User) × 100% (Persamaan 2, Saskara et al. 2024)")
    return ("Throughput (bps) = (Total Byte Paket MQTT × 8) / Durasi Pengamatan "
            "(detik) — seluruh paket MQTT yang terdeteksi (bukan hanya PUBLISH); "
            "Persentase Throughput = (Throughput / Alokasi Bandwidth User) × 100% "
            "(Persamaan 2, Saskara et al. 2024)")


def filter_sumber_label(mode, filter_text=None):
    """Label sumber data throughput yang tampil di UI/CSV/PDF."""
    if mode == "all":
        return "Tanpa filter — semua paket"
    return filter_text or "mqtt"


# ---------------------------------------------------------------------------
# V15 — Tabel perhitungan Delay & Jitter (format file referensi 1552(2).csv)
# ---------------------------------------------------------------------------
def tabel_delay_jitter(rows):
    """Bangun tabel perhitungan Delay & Jitter per baris (format 1552(2).csv).

    Kolom per baris N (N = 1..M, paket terurut waktu):
      no       : nomor paket
      time_s   : Time  — timestamp paket N (detik)
      time2    : time 2 — timestamp paket berikutnya (N+1); kosong di baris akhir
      time1    : time 1 — timestamp paket sebelumnya (N); kosong di baris akhir
      delay_ms : delay  — (time 2 − time 1) × 1000 (ms); kosong di baris akhir
      delay1   : delay 1 — Delay_N − Delay_(N+1) (selisih delay dengan baris
                 berikutnya; kosong bila delay berikutnya tidak tersedia)
      delay2   : delay 2 — nilai Delay pada baris berikutnya (Delay_(N+1));
                 kosong bila tidak tersedia
      jitter_ms: jitter  — ABS(Delay 2 − Delay 1) = |Delay_N − Delay_(N−1)|;
                 kosong pada baris pertama (belum ada Delay sebelumnya)

    Ringkasan dihitung DARI tabel ini (hanya nilai valid — sel kosong tidak
    pernah ikut dijumlahkan):
      delay_n / delay_sum_ms / delay_avg_ms
      jitter_n / jitter_sum_ms / jitter_avg_ms

    Nilai identik dengan alur file referensi: delay = 8.427 sampel dan
    jitter = 8.426 sampel untuk file 8.428 paket; total delay sama dengan
    (Time terakhir − Time pertama) × 1000 (jumlah teleskopik).
    """
    M = len(rows)
    out = []
    for i, r in enumerate(rows):
        d_now = r.get("delay_ms")
        d_next = rows[i + 1].get("delay_ms") if i + 1 < M else None
        out.append({
            "no": r.get("no"),
            "time_s": r.get("time_s"),
            "time2": rows[i + 1].get("time_s") if i + 1 < M else None,
            "time1": r.get("time_s") if i + 1 < M else None,
            "delay_ms": d_now,
            "delay1": (d_now - d_next) if (d_now is not None and d_next is not None) else None,
            "delay2": d_next,
            "jitter_ms": r.get("jitter_ms"),
        })
    d_vals = [t["delay_ms"] for t in out if t["delay_ms"] is not None]
    j_vals = [t["jitter_ms"] for t in out if t["jitter_ms"] is not None]
    summary = {
        "delay_n": len(d_vals),
        "delay_sum_ms": sum(d_vals) if d_vals else None,
        "delay_avg_ms": (sum(d_vals) / len(d_vals)) if d_vals else None,
        "jitter_n": len(j_vals),
        "jitter_sum_ms": sum(j_vals) if j_vals else None,
        "jitter_avg_ms": (sum(j_vals) / len(j_vals)) if j_vals else None,
        "packets": M,
    }
    return out, summary

LOST_SEGMENT_RE = re.compile(
    r"lost[ _-]?segment|previous segment (not captured|lost)|acked unseen segment",
    re.IGNORECASE)
RETRANS_RE = re.compile(r"retransmission", re.IGNORECASE)
DUPACK_RE = re.compile(r"duplicate ack", re.IGNORECASE)


def fmt_id(x, digits=4):
    """Format angka gaya Indonesia: koma desimal, titik ribuan (untuk teks UI/Excel)."""
    if x is None:
        return "—"
    s = f"{float(x):,.{digits}f}"
    return s.replace(",", "@").replace(".", ",").replace("@", ".")


# ---------------------------------------------------------------------------
# V6 — Grafik Analisis Trafik (bin 2,45 detik) & Porsi Protokol
# ---------------------------------------------------------------------------
BIN_GRAFIK_S = 2.45          # interval bin waktu grafik V6 (detik) — sesuai spesifikasi
BATAS_BIN_MAKS = 200_000     # pengaman memori untuk capture berdurasi sangat panjang


def _format_bps_idn(bps):
    """Format bps menjadi teks bersatuan wajar gaya Indonesia (Kbps/Mbps/Gbps)."""
    if bps is None:
        return None
    for div, unit in ((1_000_000_000.0, "Gbps"), (1_000_000.0, "Mbps"), (1_000.0, "Kbps")):
        if bps >= div:
            return fmt_id(bps / div, 2) + " " + unit
    return fmt_id(bps, 0) + " bps"


def _grafik_trafik(timed, duration, n_no_ts):
    """
    V6 — Deret waktu untuk Grafik Analisis Trafik (SELURUH trafik, bukan hanya
    MQTT — catatan ini ditampilkan pada grafik sejak V13).

    Menghasilkan dua deret pada bin tetap 2,45 detik (BIN_GRAFIK_S):
      1. throughput : (Total byte pada bin × 8) / durasi bin, dalam Kbps.
         Bin tanpa paket bernilai 0 Kbps (celah trafik nyata).
      2. iat (inter-arrival time) : rata-rata jeda kedatangan antar paket
         berurutan per bin, dalam ms. Jeda dihitung persis dengan rumus
         Delay_i aplikasi (Time_i − Time_(i−1)) dan dikelompokkan ke bin
         milik paket yang lebih akhir. Bin tanpa jeda (0–1 paket) bernilai
         None dan digambar sebagai celah garis — tidak pernah dikarang.

    Sumbu waktu = detik relatif terhadap paket bertimestamp pertama.
    """
    g = {
        "bin_s": BIN_GRAFIK_S,
        "durasi_s": duration if duration > 0 else None,
        "n_bin": 0,
        "n_paket_bin": len(timed),
        "avg_kbps": ((sum(int(p.get("length") or 0) for p in timed) * 8.0 / duration)
                     / 1000.0) if duration > 0 and timed else None,
        "tersedia": False,
        "alasan": None,
        "throughput": None,   # {waktu_s, kbps, n_paket, byte}
        "iat": None,          # {waktu_s, ms, n_jeda}
        "catatan": [],
    }
    if not timed:
        g["alasan"] = ("Tidak ada paket bertimestamp — grafik terhadap waktu "
                       "tidak dapat dihitung.")
        return g
    if duration <= 0:
        g["alasan"] = ("Durasi capture 0 detik (semua paket bertimestamp pada waktu "
                       "yang sama) — grafik terhadap waktu tidak dapat dihitung.")
        return g

    n_bin = int(math.ceil(duration / BIN_GRAFIK_S - 1e-9))
    if n_bin < 1:
        n_bin = 1
    if n_bin > BATAS_BIN_MAKS:
        g["alasan"] = (f"Durasi capture {fmt_id(duration, 0)} s menghasilkan "
                       f"{n_bin:,} bin × {fmt_id(BIN_GRAFIK_S, 2)} s (melebihi batas "
                       f"{BATAS_BIN_MAKS:,} bin) — grafik tidak dihitung.")
        return g

    t_first = timed[0]["time_s"]
    sum_bytes = [0] * n_bin
    cnt_pkt = [0] * n_bin
    gap_sum = [0.0] * n_bin
    gap_cnt = [0] * n_bin

    def _bin_of(t):
        idx = int((t - t_first) / BIN_GRAFIK_S + 1e-9)
        return 0 if idx < 0 else (n_bin - 1 if idx >= n_bin else idx)

    for p in timed:
        idx = _bin_of(p["time_s"])
        sum_bytes[idx] += int(p.get("length") or 0)
        cnt_pkt[idx] += 1

    # Jeda antar paket berurutan — nilai sama dengan Delay_i pada Detail
    # Perhitungan; setiap jeda masuk bin milik paket yang lebih akhir.
    for i in range(1, len(timed)):
        dt = timed[i]["time_s"] - timed[i - 1]["time_s"]
        if dt < 0:                       # pengaman (sudah terurut)
            continue
        idx = _bin_of(timed[i]["time_s"])
        gap_sum[idx] += dt
        gap_cnt[idx] += 1

    xs, kbps, n_pkt, bts, iat_ms, iat_n = [], [], [], [], [], []
    for i in range(n_bin):
        t0 = i * BIN_GRAFIK_S
        t1 = min((i + 1) * BIN_GRAFIK_S, duration)
        b_dur = t1 - t0
        if b_dur <= 0:                   # pengaman pembulatan float
            b_dur = BIN_GRAFIK_S
        xs.append(round(t0, 6))
        kbps.append(round(sum_bytes[i] * 8.0 / b_dur / 1000.0, 6))
        n_pkt.append(cnt_pkt[i])
        bts.append(sum_bytes[i])
        iat_n.append(gap_cnt[i])
        iat_ms.append(round(gap_sum[i] / gap_cnt[i] * 1000.0, 6) if gap_cnt[i] else None)

    catatan = [
        f"Interval bin tetap {fmt_id(BIN_GRAFIK_S, 2)} detik dihitung dari paket "
        "bertimestamp pertama; bila durasi capture tidak habis dibagi 2,45 detik, "
        "interval terakhir memakai durasi sisa yang sebenarnya.",
        "Throughput interval = (Total byte pada interval × 8) / durasi interval, "
        "dikonversi ke Kbps (1 Kbps = 1.000 bps). Interval tanpa paket ditampilkan "
        "0 Kbps (celah trafik nyata).",
        "Grafik mencakup SELURUH trafik pada file (semua protokol). Angka Throughput "
        "utama aplikasi dihitung terpisah dari sumber data pilihan pengguna "
        "(MQTT — Semua Paket MQTT, atau Tanpa Filter — Semua Paket), sehingga "
        "keduanya dapat berbeda.",
        "Grafik delay mengukur rata-rata JEDA KEDATANGAN antar paket berurutan "
        "(inter-arrival time, rumus yang sama dengan Delay_i pada Detail "
        "Perhitungan) dari satu sisi capture berdasarkan timestamp capture — "
        "BUKAN RTT maupun one-way network latency end-to-end.",
    ]
    if any(v is None for v in iat_ms):
        catatan.append("Interval tanpa paket (tidak ada jeda yang dapat dirata-rata) "
                       "digambar sebagai celah garis, bukan nol.")
    if n_no_ts:
        catatan.append(f"{fmt_id(n_no_ts, 0)} paket tanpa timestamp dikecualikan "
                       "dari kedua grafik.")

    g.update({
        "n_bin": n_bin,
        "tersedia": True,
        "throughput": {"waktu_s": xs, "kbps": kbps, "n_paket": n_pkt, "byte": bts},
        "iat": {"waktu_s": xs, "ms": iat_ms, "n_jeda": iat_n},
        "catatan": catatan,
    })
    return g


def _porsi_protokol(all_packets, capacity_bps):
    """
    V6 — Tabel Porsi Protokol (dasar rekomendasi bandwidth).

    Klasifikasi EKSKLUSIF per paket: setiap paket dihitung tepat satu kali
    pada satu kategori protokol (nama protokol utama hasil parsing/ekspor),
    sehingga jumlah byte seluruh baris SELALU sama dengan total byte trafik —
    tidak ada penghitungan ganda antar lapisan (TCP/TLS/HTTP dst.).
    Paket tanpa identifikasi protokol masuk kategori Unknown.
    """
    res = {
        "tersedia": False,
        "alasan": None,
        "total_paket": 0,
        "total_byte": 0,
        "kapasitas_bps": capacity_bps,
        "kapasitas_human": konfigurasi_proyek.format_kapasitas(capacity_bps) if capacity_bps else None,
        "baris": [],
        "catatan": [],
    }
    if not all_packets:
        res["alasan"] = "Tidak ada paket yang dapat diklasifikasikan."
        return res

    total_byte = sum(int(p.get("length") or 0) for p in all_packets)
    total_paket = len(all_packets)
    res["total_paket"] = total_paket
    res["total_byte"] = total_byte
    if total_byte <= 0:
        res["alasan"] = ("Total byte trafik 0 — distribusi porsi protokol tidak "
                         "dapat dihitung.")
        return res

    groups = {}
    n_unknown = 0
    for p in all_packets:
        name = (p.get("protocol") or "").strip()
        if not name or name == "-":
            name = "Unknown"
        if name.lower() == "unknown":
            n_unknown += 1
        g = groups.setdefault(name, [0, 0])
        g[0] += 1
        g[1] += int(p.get("length") or 0)

    baris = []
    for name, (cnt, byt) in groups.items():
        share_raw = byt / total_byte * 100.0
        baris.append({
            "protokol": name,
            "paket": cnt,
            "byte": byt,
            "share_pct": round(share_raw, 2),
            "bandwidth_bps": (share_raw / 100.0 * capacity_bps) if capacity_bps else None,
        })
    # Urut dari byte terbesar ke terkecil (nama sebagai pemecah seri yang stabil)
    baris.sort(key=lambda b: (-b["byte"], b["protokol"].lower()))
    res["baris"] = baris
    res["tersedia"] = True

    catatan = [
        "Klasifikasi eksklusif: setiap paket dihitung tepat satu kali pada kategori "
        "protokol utamanya, sehingga total byte seluruh baris selalu sama dengan "
        "total byte trafik dan tidak ada penghitungan ganda antar protokol "
        "bertingkat (mis. TCP–TLS–HTTP).",
        "Share (%) = (Total byte protokol / Total byte seluruh trafik) × 100% — "
        "distribusi byte selama periode capture, bukan pengukuran bandwidth "
        "aktual per aplikasi.",
        "Porsi Bandwidth = Share × Kapasitas Link — estimasi alokasi bandwidth "
        "per protokol, bukan hasil pengukuran.",
        "Tabel sepenuhnya dinamis: nama protokol, jumlah baris, dan nilai otomatis "
        "mengikuti isi file yang dianalisis terakhir (hasil file baru menggantikan "
        "hasil sebelumnya, tidak dicampur).",
    ]
    if n_unknown:
        catatan.append(f"{fmt_id(n_unknown, 0)} paket tanpa identifikasi protokol "
                       "dikelompokkan sebagai Unknown agar datanya tidak hilang.")
    if not capacity_bps:
        catatan.append("Kapasitas link belum diatur — kolom Porsi Bandwidth belum "
                       "dapat menampilkan estimasi bandwidth absolut (ditampilkan "
                       "sebagai —). Isi Kapasitas Link pada Analisis QoS atau atur "
                       "bandwidth default melalui Konfigurasi Jaringan.")
    res["catatan"] = catatan
    return res


# ---------------------------------------------------------------------------
# Klasifikasi TIPHON — aturan batas terdokumentasi
# ---------------------------------------------------------------------------
# ATURAN BATAS YANG DITERAPKAN (konsisten di web & Excel):
#  * Batas bawah inklusif, batas atas eksklusif, KECUALI nilai tertinggi yang
#    tertulis pada laporan (mis. delay Bagus mencakup tepat 150 dan tepat 300;
#    throughput Bagus mencakup tepat 75 s.d. tepat 100).
#  * Nilai yang jatuh di celah rentang yang tidak terdefinisi pada laporan
#    (packet loss > 15% s.d. 25%) ditandai OUT_OF_RANGE, BUKAN dikarang
#    standar barunya.
def classify_throughput_jurnal(pct):
    """Klasifikasi throughput berdasarkan Tabel 1 & Persamaan 2 —
    Saskara et al. (2024), JATI Vol. 14 No. 1 (Tabel 1 di hlm. 53).

    Tabel 1 hanya memuat nilai acuan: 100% (4), 75% (3), 50% (2), <25% (1)
    TANPA batas rentang antar nilai yang dijelaskan eksplisit.

    ATURAN V5 — tanpa rentang karangan, sesuai dasar yang benar-benar ada
    pada jurnal:

        p < 25%           -> Jelek (1)          [kondisi eksplisit Tabel 1, hlm. 53]
        25% <= p < 50%    -> STATUS_TANPA_DASAR ("Belum memiliki dasar
                             klasifikasi yang jelas") — rentang tidak dijelaskan
                             jurnal dan tidak ada contoh penerapannya; kategori
                             TIDAK dikarang
        p == 50%          -> Sedang (2)         [nilai acuan Tabel 1]
        50% <  p <= 75%   -> Bagus (3)          [acuan 75%; dasar rentang: contoh
                             penerapan penulis jurnal 73,93% -> indeks 3
                             (Tabel 5 hlm. 57 & Tabel 9 hlm. 59)]
        p >  75%          -> Sangat bagus (4)   [dasar rentang: contoh penerapan
                             penulis jurnal 84,30% -> indeks 4 (Tabel 5 hlm. 57
                             & Tabel 9 hlm. 59); nilai di atas acuan 100%
                             tetap Sangat bagus dengan keterangan]

    Nilai persis 50/75/100 mengikuti baris acuannya masing-masing.
    """
    if pct is None:
        return (None, None,
                "Persentase throughput belum dapat dihitung karena kapasitas link belum "
                "tersedia. " + konfigurasi_proyek.PESAN_BANDWIDTH_BELUM_ADA +
                " Nilai throughput dalam bps tidak boleh langsung dibandingkan dengan "
                "persentase pada Tabel 1 jurnal, sehingga kategori tidak ditebak.")

    p = fmt_id(pct, 3)
    if pct < 25:
        idx, cat = 1, "Jelek"
        dasar = (f"Persentase throughput {p}% < 25% memenuhi kondisi eksplisit Tabel 1 jurnal "
                 f"(hlm. 53) → Jelek (indeks 1).")
        return (idx, cat, dasar)
    if pct < 50:
        return (None, STATUS_TANPA_DASAR,
                f"Persentase throughput {p}% berada pada rentang 25–50% yang tidak dijelaskan "
                "pada Tabel 1 jurnal (tabel hanya memuat nilai acuan 100%, 75%, 50%, dan <25%, "
                "hlm. 53) dan tidak memiliki contoh penerapan pada jurnal → "
                + STATUS_TANPA_DASAR.lower()
                + ". Aplikasi menolak menebak kategori tanpa dasar ilmiah. "
                + CATATAN_RENTANG_TABEL1)
    if pct == 50:
        idx, cat = 2, "Sedang"
        dasar = (f"Persentase throughput {p}% sesuai nilai acuan Tabel 1 jurnal "
                 f"(50%, hlm. 53) → Sedang (indeks 2).")
        return (idx, cat, dasar)
    if pct <= 75:
        idx, cat = 3, "Bagus"
        dasar = (f"Persentase throughput {p}% berada pada rentang 50–75% → mengikuti acuan 75% "
                 "Tabel 1 (hlm. 53) → Bagus (indeks 3). Dasar rentang: penerapan tabel oleh "
                 "penulis jurnal sendiri (contoh 73,93% → indeks 3 pada Tabel 5 hlm. 57 dan "
                 "Tabel 9 hlm. 59).")
        return (idx, cat, dasar + " " + CATATAN_RENTANG_TABEL1)

    idx, cat = 4, "Sangat bagus"
    if pct > 100:
        dasar = (f"Persentase throughput {p}% melebihi acuan tertinggi Tabel 1 (100%, hlm. 53) "
                 "→ mengikuti kategori tertinggi: Sangat bagus (indeks 4). Dasar rentang: "
                 "penerapan tabel oleh penulis jurnal sendiri (contoh 84,30% → indeks 4 pada "
                 "Tabel 5 hlm. 57 dan Tabel 9 hlm. 59).")
    else:
        dasar = (f"Persentase throughput {p}% berada pada rentang 75–100% → mengikuti acuan "
                 "100% Tabel 1 (hlm. 53) → Sangat bagus (indeks 4). Dasar rentang: penerapan "
                 "tabel oleh penulis jurnal sendiri (contoh 84,30% → indeks 4 pada Tabel 5 "
                 "hlm. 57 dan Tabel 9 hlm. 59).")
    return (idx, cat, dasar + " " + CATATAN_RENTANG_TABEL1)


def classify_loss(pct):
    if pct is None:
        return (None, None, "Packet loss pengirim–penerima belum dapat diukur: jumlah paket "
                "dikirim dan diterima tidak tersedia. Gunakan input manual atau lihat "
                "indikator capture secara terpisah.")
    if pct == 0:
        return (4, "Sangat Bagus", "Packet loss 0% → Sangat Bagus (indeks 4).")
    if pct <= 3:
        return (3, "Bagus", f"Packet loss {fmt_id(pct,4)}% ≤ 3% → Bagus (indeks 3).")
    if pct <= 15:
        return (2, "Sedang", f"Packet loss {fmt_id(pct,4)}% berada pada rentang >3–15% → Sedang (indeks 2).")
    if pct > 25:
        return (1, "Buruk", f"Packet loss {fmt_id(pct,4)}% > 25% → Buruk (indeks 1).")
    # 15 < pct <= 25 : celah rentang pada tabel laporan — TIDAK dikarang standar baru
    return (None, OUT_OF_RANGE,
            f"Packet loss {fmt_id(pct,4)}% tidak memiliki kategori pada matriks laporan "
            "(tabel laporan hanya memuat 0, 3, 15, dan >25; rentang >15–25% tidak "
            "didefinisikan). Aplikasi mempertahankan matriks laporan apa adanya.")


def classify_delay(ms):
    if ms is None:
        return (None, None, "Delay belum dapat dihitung: diperlukan minimal 2 paket "
                "bertimestamp pada capture.")
    if ms < 150:
        return (4, "Sangat Bagus", f"Delay rata-rata {fmt_id(ms,4)} ms < 150 ms → Sangat Bagus (indeks 4).")
    if ms <= 300:
        return (3, "Bagus", f"Delay rata-rata {fmt_id(ms,4)} ms berada pada rentang 150–300 ms → Bagus (indeks 3).")
    if ms <= 450:
        return (2, "Sedang", f"Delay rata-rata {fmt_id(ms,4)} ms berada pada rentang 300–450 ms → Sedang (indeks 2).")
    return (1, "Buruk", f"Delay rata-rata {fmt_id(ms,4)} ms > 450 ms → Buruk (indeks 1).")


def classify_jitter(ms):
    if ms is None:
        return (None, None, "Jitter belum dapat dihitung: diperlukan minimal 3 paket "
                "bertimestamp (dua nilai delay berturut-turut).")
    if ms == 0:
        return (4, "Sangat Bagus", "Jitter rata-rata 0 ms → Sangat Bagus (indeks 4).")
    if ms <= 75:
        return (3, "Bagus", f"Jitter rata-rata {fmt_id(ms,4)} ms berada pada rentang 0–75 ms → Bagus (indeks 3).")
    if ms <= 125:
        return (2, "Sedang", f"Jitter rata-rata {fmt_id(ms,4)} ms berada pada rentang 75–125 ms → Sedang (indeks 2).")
    return (1, "Buruk", f"Jitter rata-rata {fmt_id(ms,4)} ms > 125 ms → Buruk (indeks 1).")


# ---------------------------------------------------------------------------
# Perhitungan inti
# ---------------------------------------------------------------------------
def analyze(packets, capacity_bps=None, loss_sent=None, loss_received=None, source_name="",
            bandwidth_source=None, tp_filter="mqtt"):
    """
    Menghitung seluruh parameter QoS dari daftar paket hasil pcap_reader.

    packets : list of dict dari pcap_reader (no, time_s, epoch, src, dst,
              protocol, length, info, mqtt[V13])
    capacity_bps : kapasitas link / alokasi bandwidth user dalam bps
              (Persamaan 2 jurnal) — input manual Analisis QoS
    loss_sent / loss_received : input manual jumlah paket dikirim/diterima
    bandwidth_source : teks asal nilai kapasitas link (untuk transparansi;
              ikut tersimpan pada hasil agar hasil lama tidak berubah)
    tp_filter : BARU V15 — sumber data Throughput, HANYA 2 opsi:
              "mqtt" = MQTT — Semua Paket MQTT (Default); "all" = Tanpa
              Filter Paket Data — Semua Paket. Hanya memengaruhi Throughput;
              Packet Loss, Delay, dan Jitter tetap dihitung atas SELURUH
              paket (tidak berubah oleh pilihan ini).

    Return (per_packet_rows, metrics)
      per_packet_rows : list dict per paket (no, time_s, ..., delay_ms, jitter_ms)
      metrics         : dict lengkap (hasil, tahapan, kategori, kesimpulan)

    V13: THROUGHPUT dihitung dari sumber data terpilih — Total byte = ukuran
    FRAME paket (konsisten statistik Wireshark), durasi = paket pertama s.d.
    terakhir pada sumber itu.
    V15: DELAY & JITTER per baris mengikuti alur file referensi 1552(2).csv —
    delay baris N = jeda antara paket N dan paket N+1 (Time 2 − Time 1) × 1000;
    baris pertama PUNYA delay (paket #1 → #2), baris terakhir tidak punya;
    jitter = ABS(Delay 2 − Delay 1) mulai baris kedua. Jumlah sampel delay
    M−1 dan jitter M−2 — sama persis dengan file referensi (8.427 & 8.426
    untuk 8.428 paket).
    """
    warnings = []
    all_packets = list(packets)

    # ---- V15: sumber data throughput (2 opsi) ----
    tp_filter = (tp_filter or "mqtt").strip().lower()
    if tp_filter not in ("mqtt", "all"):
        raise ValueError("Sumber data throughput tidak dikenal. Gunakan "
                         "'mqtt' (Semua Paket MQTT) atau 'all' (Semua Paket).")
    filter_text = filter_sumber_label(tp_filter)

    # ---- Pisahkan paket tanpa timestamp (SPB) ----
    timed = [p for p in all_packets if p.get("time_s") is not None]
    no_ts = len(all_packets) - len(timed)
    if no_ts:
        warnings.append(f"{no_ts:,} paket tidak memiliki timestamp dan dikecualikan "
                        "dari perhitungan delay/jitter/durasi.")

    if not timed:
        raise ValueError(
            "Tidak ada paket dengan timestamp yang dapat dianalisis. "
            "Perhitungan QoS memerlukan minimal 1 paket bertimestamp.")

    # ---- V15: urutan paket = urutan kedatangan asli (TIDAK diurutkan ulang) ----
    # Delay & jitter dihitung berurutan sesuai metode file referensi
    # 1552(2).csv: paket N dibandingkan dengan paket N+1 pada URUTAN ASLI
    # file (urutan kedatangan / nomor paket), bukan diurutkan ulang
    # berdasarkan timestamp. Pada capture normal keduanya identik; pada file
    # dengan timestamp hampir bersamaan (mis. 1552.csv baris 289-290), hasil
    # tetap mengikuti urutan file seperti alur perhitungan manual Excel.
    total_packets = len(all_packets)
    total_bytes = sum(int(p.get("length") or 0) for p in all_packets)

    t_first = timed[0]["time_s"]
    t_last = timed[-1]["time_s"]
    duration = max(0.0, t_last - t_first)

    # ---- V15: subset paket sumber throughput (2 opsi) ----
    if tp_filter == "all":
        tp_pkts = list(all_packets)
    else:
        flt = mqtt_filter.parse_filter("mqtt")
        tp_pkts = [p for p in all_packets
                   if p.get("mqtt") and flt["pred"](p["mqtt"])]
    tp_timed = [p for p in tp_pkts if p.get("time_s") is not None]
    tp_timed.sort(key=lambda p: (p["time_s"], p.get("no") or 0))
    tp_bytes = sum(int(p.get("length") or 0) for p in tp_pkts)
    tp_n_msg = sum(len(p.get("mqtt") or []) for p in tp_pkts)
    if tp_timed:
        tp_t_first = tp_timed[0]["time_s"]
        tp_t_last = tp_timed[-1]["time_s"]
        tp_duration = max(0.0, tp_t_last - tp_t_first)
    else:
        tp_t_first = tp_t_last = None
        tp_duration = 0.0

    # ---- Delay & Jitter per paket (V15 — alur file referensi 1552(2).csv) ----
    # Baris N: delay = jeda antara paket N dan paket N+1 (Time 2 − Time 1) × 1000.
    # Baris pertama punya delay (paket #1 → #2); baris terakhir kosong (tidak
    # ada paket berikutnya). Jitter = ABS(Delay 2 − Delay 1) = |Delay_N −
    # Delay_(N−1)| — mulai baris kedua; baris pertama kosong (belum ada
    # Delay sebelumnya). Tidak ada nilai yang dikarang.
    rows = []
    delays = []
    jitters = []
    n_timed = len(timed)
    for i, p in enumerate(timed):
        delay_ms = None
        jitter_ms = None
        if i + 1 < n_timed:
            delay_ms = (timed[i + 1]["time_s"] - p["time_s"]) * 1000.0
            prev_delay = delays[i - 1] if i > 0 else None
            if prev_delay is not None:
                jitter_ms = abs(delay_ms - prev_delay)
        delays.append(delay_ms)
        jitters.append(jitter_ms)
        rows.append({
            "no": p.get("no") or (i + 1),
            "time_s": p["time_s"],
            "src": p.get("src") or "-",
            "dst": p.get("dst") or "-",
            "protocol": p.get("protocol") or "-",
            "length": int(p.get("length") or 0),
            "info": p.get("info") or "",
            "mqtt": "MQTT" if p.get("mqtt") else "",
            "delay_ms": delay_ms,
            "jitter_ms": jitter_ms,
        })

    d_valid = [d for d in delays if d is not None]
    j_valid = [j for j in jitters if j is not None]
    avg_delay = sum(d_valid) / len(d_valid) if d_valid else None
    avg_jitter = sum(j_valid) / len(j_valid) if j_valid else None

    # ---- Throughput (V15: sumber data dipilih pengguna — 2 opsi) ----
    if not tp_pkts:
        throughput_bps = None
        if tp_filter == "mqtt":
            warnings.append(
                "Tidak ada paket MQTT pada file ini — throughput tidak dihitung "
                "(tidak ada angka palsu). Pastikan capture memuat trafik MQTT atau "
                "pilih sumber 'Tanpa Filter Paket Data — Semua Paket'.")
        else:
            warnings.append("Tidak ada paket pada file ini — throughput tidak dihitung.")
    elif tp_duration <= 0:
        throughput_bps = None
        warnings.append("Durasi pengamatan 0 detik (semua paket bertimestamp sama) — "
                        "throughput tidak dapat dihitung.")
    elif tp_bytes <= 0:
        throughput_bps = None
        warnings.append("Total byte sumber throughput 0 — throughput tidak dapat dihitung.")
    else:
        throughput_bps = tp_bytes * 8.0 / tp_duration
    throughput_kbps = throughput_bps / 1000.0 if throughput_bps is not None else None
    throughput_mbps = throughput_bps / 1_000_000.0 if throughput_bps is not None else None

    tp_pct = None
    if throughput_bps is not None and capacity_bps and capacity_bps > 0:
        tp_pct = throughput_bps / capacity_bps * 100.0
    elif throughput_bps is not None and capacity_bps is None:
        pass  # alokasi bandwidth belum ditetapkan — keterangan jujur, bukan tebakan

    tp_idx, tp_cat, tp_reason = classify_throughput_jurnal(tp_pct)

    # ---- Packet Loss ----
    loss = _packet_loss(all_packets, rows, loss_sent, loss_received)
    warnings.extend(loss.pop("_warnings"))

    # ---- V6: Grafik Analisis Trafik & Porsi Protokol ----
    grafik = _grafik_trafik(timed, duration, no_ts)
    porsi = _porsi_protokol(all_packets, capacity_bps)

    # ---- Skor gabungan (informasi tambahan; bukan bagian matriks laporan) ----
    delay_idx, delay_cat, delay_reason = classify_delay(avg_delay)
    jitter_idx, jitter_cat, jitter_reason = classify_jitter(avg_jitter)
    indices = [x for x in (tp_idx, loss["index"], delay_idx, jitter_idx)
               if x is not None]
    overall = sum(indices) / len(indices) if len(indices) == 4 else None

    # ---- Rakit metrics ----
    metrics = {
        "source_file": source_name,
        "packets": total_packets,
        "packets_timed": len(timed),
        "packets_no_ts": no_ts,
        "bytes": total_bytes,
        "duration_s": duration if duration > 0 else None,
        "time_first": t_first,
        "time_last": t_last,
        # ---- V15: data sumber throughput yang dipakai (2 opsi) ----
        "mqtt": {
            "mode": tp_filter,
            "mode_label": TP_MODE_LABELS.get(tp_filter, filter_text),
            "filter": filter_text,
            "packets": len(tp_pkts),
            "packets_timed": len(tp_timed),
            "bytes": tp_bytes,
            "messages": tp_n_msg,
            "duration_s": tp_duration if tp_duration > 0 else None,
            "time_first": tp_t_first,
            "time_last": tp_t_last,
            "semua_trafik_note": ("Packet Loss, Delay, Jitter, grafik trafik, dan "
                                  "porsi protokol tetap dihitung atas SELURUH trafik "
                                  "dalam file — pilihan sumber throughput tidak "
                                  "mengubah ketiga parameter tersebut."),
        },
        "throughput": {
            "bps": throughput_bps,
            "kbps": throughput_kbps,
            "mbps": throughput_mbps,
            "capacity_bps": capacity_bps,
            "capacity_human": konfigurasi_proyek.format_kapasitas(capacity_bps) if capacity_bps else None,
            "bandwidth_source": bandwidth_source if capacity_bps else None,
            "pct": tp_pct,
            "index": tp_idx,
            "category": tp_cat,
            "reason": tp_reason,
            "reference": REFERENSI_THROUGHPUT,
            "reference_pages": REFERENSI_HALAMAN_THROUGHPUT,
            "reference_url": REFERENSI_THROUGHPUT_URL,
            "rumus": rumus_throughput(tp_filter),
            "mode": tp_filter,
            "mode_label": TP_MODE_LABELS.get(tp_filter, filter_text),
            "filter": filter_text,
            # kunci "mqtt_*" dipertahankan untuk kompatibilitas modul lain;
            # isinya = sumber data throughput yang dipilih (mqtt / semua paket)
            "mqtt_packets": len(tp_pkts),
            "mqtt_bytes": tp_bytes,
            "mqtt_duration_s": tp_duration if tp_duration > 0 else None,
            "mqtt_messages": tp_n_msg,
            **_throughput_steps(tp_filter, tp_bytes, tp_duration, throughput_bps,
                                capacity_bps, tp_pct, tp_idx, tp_cat,
                                filter_text, len(tp_pkts)),
        },
        "loss": {**loss, "rumus": RUMUS_PARAMETER["loss"]},
        "delay": {
            "avg_ms": avg_delay,
            "n": len(d_valid),
            "sum_ms": sum(d_valid) if d_valid else None,
            "min_ms": min(d_valid) if d_valid else None,
            "max_ms": max(d_valid) if d_valid else None,
            "index": delay_idx,
            "category": delay_cat,
            "reason": delay_reason,
            "rumus": RUMUS_PARAMETER["delay"],
            **_delay_steps(timed, delays, d_valid, avg_delay),
        },
        "jitter": {
            "avg_ms": avg_jitter,
            "n": len(j_valid),
            "sum_ms": sum(j_valid) if j_valid else None,
            "min_ms": min(j_valid) if j_valid else None,
            "max_ms": max(j_valid) if j_valid else None,
            "index": jitter_idx,
            "category": jitter_cat,
            "reason": jitter_reason,
            "rumus": RUMUS_PARAMETER["jitter"],
            **_jitter_steps(delays, j_valid, avg_jitter),
        },
        "overall_index": overall,
        "warnings": warnings,
        "matrix": TIPHON_MATRIX,
        "tabel1_throughput": TABEL1_THROUGHPUT_JURNAL,
        "referensi_throughput": REFERENSI_THROUGHPUT,
        "referensi_halaman": REFERENSI_HALAMAN_THROUGHPUT,
        "referensi_url": REFERENSI_THROUGHPUT_URL,
        # ---- BARU V6 ----
        "grafik": grafik,
        "porsi_protokol": porsi,
    }
    metrics["conclusion"] = _conclusion(metrics)
    return rows, metrics


# ---------------------------------------------------------------------------
# Packet loss (mode manual / indikator)
# ---------------------------------------------------------------------------
def _packet_loss(packets, rows, sent=None, received=None):
    warnings = []
    info_text = " ".join(str(r.get("info") or "") for r in rows) if rows else ""
    lost_ind = len(LOST_SEGMENT_RE.findall(info_text))
    retrans = len(RETRANS_RE.findall(info_text))
    dupack = len(DUPACK_RE.findall(info_text))
    total = len(packets)

    manual = sent is not None and received is not None
    result = {
        "mode": None, "sent": None, "received": None, "lost": None,
        "pct": None, "lost_indicators": lost_ind,
        "retransmissions": retrans, "duplicate_acks": dupack,
        "index": None, "category": None, "reason": None,
        "note": "", "steps": [], "variables": [],
        "_warnings": warnings,
    }

    if manual:
        try:
            sent = int(sent)
            received = int(received)
        except Exception:
            result["mode"] = "manual_tidak_valid"
            result["note"] = ("Input manual packet loss tidak valid — harus berupa "
                              "angka bulat. Analisis kembali ke indikator capture.")
            warnings.append("Input manual packet loss diabaikan karena tidak valid.")
        else:
            if sent <= 0:
                result["mode"] = "manual_tidak_valid"
                result["note"] = ("Jumlah paket dikirim harus lebih besar dari 0 agar "
                                  "packet loss dapat dihitung.")
                warnings.append("Input manual diabaikan: paket dikirim harus > 0.")
            elif received < 0:
                result["mode"] = "manual_tidak_valid"
                result["note"] = "Jumlah paket diterima tidak boleh negatif."
            else:
                lost = sent - received
                result["mode"] = "manual"
                result["sent"] = sent
                result["received"] = received
                result["lost"] = lost
                if lost < 0:
                    result["pct"] = None
                    result["note"] = (
                        "Data tidak konsisten: paket diterima lebih banyak daripada "
                        "paket dikirim (mungkin mencakup paket ACK/ulang). Nilai "
                        "packet loss tidak dihitung agar tidak menghasilkan angka palsu.")
                    idx, cat, reason = classify_loss(None)
                    warnings.append("Input manual: diterima > dikirim — data tidak konsisten.")
                else:
                    pct = lost / sent * 100.0
                    result["pct"] = pct
                    idx, cat, reason = classify_loss(pct)
                    result["note"] = (
                        "Dihitung dari input manual jumlah paket dikirim vs diterima. "
                        "Pengukuran ini menggambarkan sisi yang diamati; untuk hasil "
                        "end-to-end yang pasti, kedua sisi harus diukur.")
                result["index"], result["category"], result["reason"] = idx, cat, reason
                result["steps"] = _loss_steps_manual(sent, received, lost, result["pct"])
                result["variables"] = [
                    {"name": "Jumlah Paket Dikirim", "value": f"{sent:,}", "desc": "Dari input manual pengguna."},
                    {"name": "Jumlah Paket Diterima", "value": f"{received:,}", "desc": "Dari input manual pengguna."},
                    {"name": "Jumlah Paket Hilang", "value": f"{lost:,}", "desc": "Dikirim − Diterima."},
                ]
                return result

    # --- Mode indikator capture (estimasi) ---
    if total == 0:
        idx, cat, reason = classify_loss(None)
        result["mode"] = "tidak_tersedia"
        result["note"] = "Tidak ada paket."
        result["index"], result["category"], result["reason"] = idx, cat, reason
        return result

    has_info_source = bool(info_text.strip())
    est_pct = lost_ind / total * 100.0
    result["mode"] = "indikator"
    result["pct"] = est_pct
    idx, cat, reason = classify_loss(est_pct)
    result["index"], result["category"], result["reason"] = idx, cat, reason

    if has_info_source:
        result["note"] = (
            f"ESTIMASI berbasis indikator Wireshark pada teks Info: {lost_ind:,} indikator "
            f"lost segment dari {total:,} paket ({fmt_id(est_pct,4)}%). Ini BUKAN pengukuran "
            "packet loss end-to-end yang pasti karena capture hanya melihat satu sisi. "
            f"Retransmission: {retrans:,} · Duplicate ACK: {dupack:,} (dilaporkan terpisah, "
            "tidak disamakan dengan paket hilang). Untuk pengukuran sesuai rumus laporan "
            "((Dikirim − Diterima)/Dikirim), gunakan input manual paket dikirim/diterima.")
    else:
        result["note"] = (
            "File capture ini tidak memuat teks Info (mis. PCAP tanpa diseksi Wireshark), "
            f"sehingga tidak ada indikator packet loss yang dapat dibaca. Nilai {fmt_id(est_pct,4)}% "
            "berarti TIDAK ADA indikator pada file, BUKAN bukti mutlak tidak ada packet loss. "
            "Untuk mengukur sesuai rumus laporan ((Dikirim − Diterima)/Dikirim), isi input "
            "manual jumlah paket dikirim dan diterima.")
    result["steps"] = _loss_steps_indicator(lost_ind, total, est_pct, idx, cat)
    result["variables"] = [
        {"name": "Jumlah Paket Dikirim", "value": f"{total:,}",
         "desc": "Tidak tersedia pada satu sisi capture — dipakai total paket tertangkap sebagai penaksir."},
        {"name": "Jumlah Paket Diterima", "value": f"{total - lost_ind:,}",
         "desc": f"Penaksir: total paket − {lost_ind:,} indikator lost segment."},
        {"name": "Indikator lost segment", "value": f"{lost_ind:,}",
         "desc": "Dihitung dari teks Info Wireshark (previous segment not captured / lost_segment)."},
    ]
    return result


def _loss_steps_manual(sent, received, lost, pct):
    steps = [
        {"label": "Tahap 1", "expr": "Jumlah paket hilang = Paket dikirim − Paket diterima",
         "result": f"{sent:,} − {received:,} = {lost:,} paket"},
    ]
    if pct is not None:
        steps.append({"label": "Tahap 2",
                      "expr": "Packet Loss (%) = (Paket hilang / Paket dikirim) × 100%",
                      "result": f"({lost:,} / {sent:,}) × 100% = {fmt_id(pct,4)}%"})
        steps.append({"label": "Hasil", "expr": "Packet Loss",
                      "result": f"{fmt_id(pct,4)}%"})
    else:
        steps.append({"label": "Catatan", "expr": "Diterima > dikirim",
                      "result": "Data tidak konsisten — tidak dihitung"})
    return steps


def _loss_steps_indicator(lost_ind, total, pct, idx, cat):
    return [
        {"label": "Tahap 1",
         "expr": "Hitung jumlah indikator 'lost segment' pada teks Info Wireshark",
         "result": f"{lost_ind:,} indikator"},
        {"label": "Tahap 2 (perkiraan)",
         "expr": "Perkiraan = (Indikator lost segment / Total paket tertangkap) × 100% — "
                 "BUKAN rumus laporan ((Dikirim − Diterima)/Dikirim)",
         "result": f"({lost_ind:,} / {total:,}) × 100% = {fmt_id(pct,4)}% (perkiraan)"},
        {"label": "Hasil (estimasi)", "expr": "Indikator kehilangan paket dari capture",
         "result": f"{fmt_id(pct,4)}% → {cat or '—'}"},
        {"label": "Sifat angka",
         "expr": "Indikator satu titik capture — BUKAN packet loss end-to-end",
         "result": "Untuk packet loss sesuai rumus laporan, isi input manual "
                   "paket dikirim/diterima bila angkanya diketahui"},
    ]


# ---------------------------------------------------------------------------
# Tahapan per parameter (untuk UI dan Excel)
# ---------------------------------------------------------------------------
def _throughput_steps(tp_filter, tp_bytes, tp_duration, bps, capacity_bps, pct, idx, cat,
                      filter_text="mqtt", tp_packets=0):
    if tp_filter == "all":
        nama_sumber = "Semua Paket"
        ket_sumber = "semua paket yang tertangkap dalam file capture, tanpa membatasi protokol"
    else:
        nama_sumber = "Paket MQTT"
        ket_sumber = "seluruh paket MQTT yang terdeteksi (bukan hanya PUBLISH)"
    variables = [
        {"name": f"Total Byte {nama_sumber}", "value": f"{tp_bytes:,}",
         "desc": f"Jumlah ukuran FRAME {ket_sumber} ({tp_packets:,} paket) — "
                 "konsisten dengan statistik Wireshark, bukan payload saja."},
        {"name": "8", "value": "8", "desc": "Konversi byte ke bit (1 byte = 8 bit)."},
        {"name": "Durasi Pengamatan", "value": f"{fmt_id(tp_duration,6)}",
         "desc": "Selisih timestamp paket pertama dan paket terakhir pada sumber "
                 "data throughput (detik)."},
    ]
    steps = []
    if bps is not None:
        bits = tp_bytes * 8
        steps.append({"label": "Tahap 1", "expr": f"{tp_bytes:,} × 8", "result": f"{bits:,} bit"})
        steps.append({"label": "Tahap 2", "expr": f"{bits:,} / {fmt_id(tp_duration,6)}",
                      "result": f"{fmt_id(bps,3)} bps"})
        steps.append({"label": "Hasil", "expr": "Throughput",
                      "result": f"{fmt_id(bps,3)} bps ≈ {fmt_id(bps/1000,3)} Kbps ≈ {fmt_id(bps/1e6,6)} Mbps"})
        if capacity_bps:
            steps.append({"label": "Tahap 3 (persentase — Persamaan 2)",
                          "expr": f"Persentase Throughput = ({fmt_id(bps,3)} bps / "
                                  f"{fmt_id(capacity_bps,0)} bps kapasitas link) × 100%",
                          "result": f"{fmt_id(pct,3)}%"})
            if cat:
                steps.append({"label": "Kategori (Tabel 1 jurnal)",
                              "expr": f"Persentase throughput {fmt_id(pct,3)}% dicocokkan dengan Tabel 1 jurnal",
                              "result": f"{cat} (indeks {idx})" if idx else cat})
            else:
                steps.append({"label": "Kategori throughput",
                              "expr": f"Persentase {fmt_id(pct,3)}% dicocokkan dengan Tabel 1 jurnal",
                              "result": STATUS_TANPA_DASAR})
        else:
            steps.append({"label": "Kategori throughput",
                          "expr": "Kapasitas link belum tersedia",
                          "result": "Persentase & kategori ditunda — "
                                    + konfigurasi_proyek.PESAN_BANDWIDTH_BELUM_ADA})
    else:
        if tp_packets == 0:
            steps.append({"label": "Tidak dapat dihitung",
                          "expr": ("Tidak ada paket pada file"
                                   if tp_filter == "all" else
                                   "Tidak ada paket MQTT pada file"),
                          "result": "Throughput tidak dihitung agar tidak menghasilkan angka palsu"})
        else:
            steps.append({"label": "Tidak dapat dihitung",
                          "expr": "Durasi pengamatan atau total byte tidak valid",
                          "result": "Throughput tidak dihitung agar tidak menghasilkan angka palsu"})
    note = ("V15: Throughput dihitung dari sumber data yang dipilih pengguna "
            f"('{filter_text}') dengan rumus Throughput = (Total Byte × 8) / Durasi "
            "Pengamatan — durasi = selisih timestamp paket pertama dan terakhir pada "
            "sumber tersebut. Ukuran byte memakai ukuran FRAME paket (konsisten "
            "statistik Wireshark), bukan payload saja. Pilihan sumber HANYA "
            "memengaruhi Throughput; Packet Loss, Delay, dan Jitter tetap dihitung "
            "atas seluruh paket. Angka dalam bps adalah throughput aktual; Tabel 1 "
            "jurnal menggunakan PERSENTASE, sehingga persentase dihitung dengan "
            "Persamaan 2 (Saskara et al., 2024, hlm. 54): (Throughput / Alokasi "
            "Bandwidth User) × 100% — samakan satuan sebelum membagi. Kapasitas "
            "link diisi langsung pada halaman Analisis QoS (input manual, tidak "
            "tersimpan). Kategori tidak pernah ditebak: tanpa kapasitas link, "
            "persentase dan kategori ditunda dengan pemberitahuan. "
            + REFERENSI_THROUGHPUT)
    return {"steps": steps, "variables": variables, "note": note}


def _delay_steps(timed, delays, d_valid, avg_delay):
    n = len(d_valid)
    variables = [
        {"name": "Time 2", "value": "timestamp paket berikutnya",
         "desc": "Waktu kedatangan paket BERIKUTNYA (paket N+1) — detik, relatif "
                 "terhadap paket pertama."},
        {"name": "Time 1", "value": "timestamp paket sebelumnya",
         "desc": "Waktu kedatangan paket SEBELUMNYA (paket N — sama dengan kolom "
                 "Time pada baris ini) — detik."},
        {"name": "1000", "value": "1000", "desc": "Konversi detik ke milidetik."},
    ]
    steps = []
    if n:
        # V15: baris pertama SUDAH memiliki delay (paket #1 → #2), sesuai
        # alur file referensi 1552(2).csv.
        i0 = next(i for i, d in enumerate(delays) if d is not None)
        t_now, t_next = timed[i0]["time_s"], timed[i0 + 1]["time_s"]
        diff = t_next - t_now
        steps.append({"label": "Contoh baris pertama (paket #" + str(i0 + 1) + " → #"
                      + str(i0 + 2) + ")",
                      "expr": f"({fmt_id(t_next,7)} − {fmt_id(t_now,7)}) × 1000",
                      "result": f"{fmt_id(diff,7)} × 1000 = {fmt_id(delays[i0],4)} ms"})
        steps.append({"label": "Tahap jumlah",
                      "expr": "Total Delay = Σ seluruh Delay valid",
                      "result": f"{fmt_id(sum(d_valid),4)} ms (dari {n:,} sampel Delay valid)"})
        steps.append({"label": "Tahap rata-rata",
                      "expr": "Average Delay = Total Delay / Jumlah sampel Delay valid",
                      "result": f"{fmt_id(sum(d_valid),4)} / {n:,} = {fmt_id(avg_delay,4)} ms"})
        if avg_delay is not None:
            _, cat, _ = classify_delay(avg_delay)
            steps.append({"label": "Kategori TIPHON", "expr": "Dicocokkan dengan matriks",
                          "result": f"{cat}"})
        note = ("Delay di sini adalah SELISIH WAKTU KEDATANGAN antar paket berurutan "
                "(inter-arrival time) dari satu file capture, dihitung persis seperti "
                "alur file referensi 1552(2).csv: Delay = (Time 2 − Time 1) × 1000 "
                "dengan Time 2 = timestamp paket berikutnya dan Time 1 = timestamp "
                "paket sebelumnya. Baris pertama memiliki delay (paket #1 → #2); "
                "baris TERAKHIR tidak memiliki paket berikutnya sehingga kolom "
                "delay-nya kosong — tidak pernah diisi angka palsu. Ini TIDAK "
                "otomatis sama dengan one-way latency pengirim → penerima. "
                "Timestamp diurutkan sebelum dihitung.")
    else:
        steps.append({"label": "Tidak dapat dihitung",
                      "expr": "Diperlukan minimal 2 paket bertimestamp",
                      "result": "Delay tidak dihitung"})
        note = "Delay membutuhkan minimal 2 paket bertimestamp pada file capture."
    return {"steps": steps, "variables": variables, "note": note}


def _jitter_steps(delays, j_valid, avg_jitter):
    n = len(j_valid)
    variables = [
        {"name": "Delay 2", "value": "nilai Delay pada baris ini",
         "desc": "Delay baris yang dibandingkan dengan baris sebelumnya (Delay_N) — ms."},
        {"name": "Delay 1", "value": "nilai Delay pada baris sebelumnya",
         "desc": "Delay baris sebelumnya (Delay_(N−1)) — ms."},
        {"name": "ABS", "value": "nilai mutlak",
         "desc": "Selisih diambil sebagai nilai positif (mutlak)."},
    ]
    steps = []
    if n:
        # V15: jitter pertama ada pada baris kedua (butuh Delay baris pertama).
        i0 = None
        for i in range(1, len(delays)):
            if delays[i] is not None and delays[i - 1] is not None:
                i0 = i
                break
        d_prev, d_now = delays[i0 - 1], delays[i0]
        steps.append({"label": "Contoh baris pertama (paket #" + str(i0 + 1) + ")",
                      "expr": f"ABS({fmt_id(d_now,4)} − {fmt_id(d_prev,4)})",
                      "result": f"ABS({fmt_id(d_now - d_prev,4)}) = {fmt_id(abs(d_now - d_prev),4)} ms"})
        steps.append({"label": "Tahap jumlah",
                      "expr": "Total Jitter = Σ seluruh Jitter valid",
                      "result": f"{fmt_id(sum(j_valid),4)} ms (dari {n:,} sampel Jitter valid)"})
        steps.append({"label": "Tahap rata-rata",
                      "expr": "Average Jitter = Total Jitter / Jumlah sampel Jitter valid",
                      "result": f"{fmt_id(sum(j_valid),4)} / {n:,} = {fmt_id(avg_jitter,4)} ms"})
        if avg_jitter is not None:
            _, cat, _ = classify_jitter(avg_jitter)
            steps.append({"label": "Kategori TIPHON", "expr": "Dicocokkan dengan matriks",
                          "result": f"{cat}"})
        note = ("Jitter = ABS(Delay 2 − Delay 1) — nilai mutlak selisih dua nilai "
                "Delay berurutan, sama persis dengan alur file referensi "
                "1552(2).csv. Baris pertama tidak memiliki nilai Delay sebelumnya "
                "sehingga jitter-nya kosong (ditampilkan '-', bukan angka buatan); "
                "jumlah sampel Jitter = jumlah sampel Delay − 1.")
    else:
        steps.append({"label": "Tidak dapat dihitung",
                      "expr": "Diperlukan minimal 3 paket bertimestamp (dua delay berturut-turut)",
                      "result": "Jitter tidak dihitung"})
        note = "Jitter membutuhkan minimal 3 paket bertimestamp (dua nilai delay berturut-turut)."
    return {"steps": steps, "variables": variables, "note": note}


# ---------------------------------------------------------------------------
# Kesimpulan otomatis (Bahasa Indonesia)
# ---------------------------------------------------------------------------
def _conclusion(m):
    c = []
    tp = m["throughput"]
    lo = m["loss"]
    de = m["delay"]
    ji = m["jitter"]
    mq = m.get("mqtt") or {}

    src = m.get("source_file") or ""
    bps_txt = f"{fmt_id(tp['bps'],0)} bps" if tp["bps"] is not None else "tidak dapat dihitung"
    mode = tp.get("mode") or "mqtt"
    if mode == "all":
        sumber_txt = ("semua paket dalam file (tanpa filter)")
        paket_txt = (f", dihitung dari {fmt_id(tp.get('mqtt_packets'), 0)} paket "
                     f"({fmt_id(tp.get('mqtt_bytes'), 0)} byte frame) dalam durasi "
                     f"{fmt_id(tp.get('mqtt_duration_s'), 6)} detik")
    else:
        sumber_txt = ("trafik MQTT — seluruh paket MQTT yang terdeteksi "
                      f"(sumber: '{mq.get('filter') or 'mqtt'}')")
        paket_txt = (f", dihitung dari {fmt_id(tp.get('mqtt_packets'), 0)} paket MQTT "
                     f"({fmt_id(tp.get('mqtt_bytes'), 0)} byte frame) dalam durasi "
                     f"{fmt_id(tp.get('mqtt_duration_s'), 6)} detik")
    c.append(
        (f"Berdasarkan hasil pengujian file {src}, " if src else "Berdasarkan hasil pengujian, ")
        + f"throughput {sumber_txt} sebesar {bps_txt}"
        + (f" (≈ {fmt_id(tp['kbps'],1)} Kbps)" if tp["kbps"] is not None else "")
        + (paket_txt + "." if tp["bps"] is not None else ".")
        )
    if tp.get("mqtt_packets") == 0:
        if mode == "mqtt":
            c.append("Tidak ada paket MQTT pada file ini, sehingga throughput tidak "
                     "dihitung — aplikasi tidak mengarang angka throughput. Pastikan "
                     "capture memuat trafik MQTT (port standar 1883/8883) atau pilih "
                     "sumber 'Tanpa Filter Paket Data — Semua Paket', lalu analisis ulang.")
        else:
            c.append("Tidak ada paket pada file ini, sehingga throughput tidak dihitung — "
                     "aplikasi tidak mengarang angka throughput.")
    if tp["pct"] is not None and tp["category"]:
        c.append(f"Terhadap kapasitas link {tp.get('capacity_human') or fmt_id(tp['capacity_bps'],0) + ' bps'} "
                 f"({tp.get('bandwidth_source') or 'sumber bandwidth tersimpan'}), throughput mencapai "
                 f"{fmt_id(tp['pct'],3)}% sehingga termasuk kategori {tp['category']} "
                 f"(indeks {tp['index']}) menurut Tabel 1 jurnal. " + REFERENSI_THROUGHPUT)
    elif tp["pct"] is not None and not tp["category"]:
        c.append(f"Terhadap kapasitas link {tp.get('capacity_human') or fmt_id(tp['capacity_bps'],0) + ' bps'}, "
                 f"throughput mencapai {fmt_id(tp['pct'],3)}%. Namun kategori throughput "
                 + STATUS_TANPA_DASAR.lower()
                 + " karena rentang tersebut tidak dijelaskan pada Tabel 1 jurnal dan tidak "
                 "memiliki contoh penerapan — aplikasi tidak mengarang kategori. "
                 + REFERENSI_THROUGHPUT)
    else:
        c.append("Persentase dan kategori throughput belum dapat dihitung karena kapasitas link "
                 "belum tersedia. " + konfigurasi_proyek.PESAN_BANDWIDTH_BELUM_ADA +
                 " Throughput aktual dalam bps tidak boleh langsung dibandingkan dengan "
                 "persentase pada Tabel 1 jurnal, sehingga kategori tidak ditebak.")

    if lo["mode"] == "manual" and lo["pct"] is not None:
        c.append(f"Packet loss pengirim–penerima (sesuai rumus laporan) sebesar "
                 f"{fmt_id(lo['pct'],4)}% dihitung dari data jumlah paket dikirim vs diterima "
                 f"({lo['sent']:,} dikirim, {lo['received']:,} diterima) dan termasuk "
                 f"kategori {lo['category']} (indeks {lo['index']}) berdasarkan matriks acuan "
                 "TIPHON. Angka ini menggambarkan sisi yang diamati; pengukuran end-to-end "
                 "yang pasti memerlukan data kedua sisi.")
    elif lo["mode"] == "indikator":
        c.append(f"Indikator kehilangan paket dari capture Wireshark (estimasi) sebesar "
                 f"{fmt_id(lo['pct'],4)}% "
                 f"({lo['lost_indicators']:,} indikator lost segment dari {m['packets']:,} paket), "
                 f"kategori {lo['category'] or OUT_OF_RANGE.lower()}. Ini BUKAN packet loss "
                 "end-to-end — capture hanya melihat satu titik, sehingga aplikasi tidak "
                 "menyatakan packet loss end-to-end 0% hanya karena tidak ada indikator. "
                 "Gunakan input manual dikirim/diterima bila angkanya diketahui.")
    else:
        c.append("Packet loss belum dapat diukur secara akurat dari data yang tersedia; "
                 "gunakan input manual jumlah paket dikirim/diterima.")

    if de["avg_ms"] is not None:
        c.append(f"Nilai delay rata-rata sebesar {fmt_id(de['avg_ms'],4)} ms dan termasuk "
                 f"kategori {de['category']} (indeks {de['index']}) berdasarkan matriks "
                 "acuan TIPHON. Angka ini merupakan inter-arrival time dari capture, "
                 "bukan one-way latency.")
    else:
        c.append("Delay rata-rata tidak dapat dihitung karena paket bertimestamp kurang dari 2.")

    if ji["avg_ms"] is not None:
        c.append(f"Nilai jitter rata-rata sebesar {fmt_id(ji['avg_ms'],4)} ms dan termasuk "
                 f"kategori {ji['category']} (indeks {ji['index']}) berdasarkan matriks acuan TIPHON.")
    else:
        c.append("Jitter rata-rata tidak dapat dihitung karena tidak ada dua nilai delay berturut-turut.")

    if m["overall_index"] is not None:
        c.append(f"Indeks gabungan (rata-rata empat parameter) = {fmt_id(m['overall_index'],2)} "
                 "— informasi tambahan aplikasi, bukan bagian dari matriks laporan.")
    c.append("Kesimpulan mengikuti angka sebagaimana adanya: aplikasi tidak pernah "
             "menyatakan jaringan sangat baik bila data tidak mendukung.")
    return c
