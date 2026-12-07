# -*- coding: utf-8 -*-
"""
csv_hasil.py — Pembangun "Download CSV Hasil QoS" V15 MINT QoS Analyzer
=======================================================================
Developed by Steven Chandra Wijaya — MINT QoS Analyzer V15

V15 (permintaan utama): file CSV hasil unduhan WAJIB memuat RUMUS
perhitungan sebagai teks yang terbaca di Microsoft Excel, plus tabel
perhitungan Delay & Jitter per baris yang mengikuti persis susunan kolom
file referensi 1552(2).csv:

    No;Time;;;time 2;time 1;delay;;delay 1;delay 2;jitter

Struktur file (6 bagian, sesuai permintaan V15):
  1. SUMMARY
  2. THROUGHPUT
  3. PACKET LOSS
  4. DELAY & JITTER   (rumus + keterangan variabel + tabel per baris +
                       Total / Average Delay & Jitter + jumlah sampel)
  5. MATRIKS TIPHON
  6. RAW DATA

CATATAN TEKNIS (jujur): CSV adalah file teks, bukan workbook Excel —
rumus ditulis sebagai PENJELASAN TEKS beserta nilai perhitungan setiap
baris, bukan formula Excel aktif. Format kompatibel Microsoft Excel
Windows: delimiter titik-koma, CRLF, UTF-8 BOM, koma desimal Indonesia.

Semua angka diambil dari hasil qos_engine.analyze() yang sama dengan
Dashboard/PDF — tidak ada angka karangan. Ringkasan Delay & Jitter
dihitung LANGSUNG dari tabel per baris yang ditulis di atasnya sehingga
selalu konsisten (sel kosong tidak pernah ikut dijumlahkan).
"""

import io
import csv as csv_mod
from datetime import datetime

from . import qos_engine
from . import konfigurasi_proyek
from . import identitas_proyek


# ---------------------------------------------------------------------------
# Format angka Indonesia (titik ribuan, koma desimal) — kompatibel Excel ID
# ---------------------------------------------------------------------------
def _id(x, digits=4):
    """Angka gaya Indonesia; kosong bila None (sel kosong = data tidak ada)."""
    if x is None:
        return ""
    s = f"{float(x):,.{digits}f}"
    return s.replace(",", "@").replace(".", ",").replace("@", ".")


def _int(x):
    if x is None:
        return ""
    return f"{int(x):,}".replace(",", ".")


def _num_cell(x):
    """Sel CSV berisi ANGKA apa adanya (tidak terpotong, koma desimal)."""
    if x is None:
        return ""
    # 12 digit desimal; tanpa notasi ilmiah; tanpa pemisah ribuan agar
    # Excel membaca kolom ini sebagai angka.
    s = f"{float(x):.12f}".rstrip("0")
    if s.endswith("."):
        s += "0"
    return s.replace(".", ",")


# ---------------------------------------------------------------------------
# Bagian 1 — SUMMARY
# ---------------------------------------------------------------------------
def _bagian_summary(w, metrics, meta, filename, analysis_time):
    tp, lo, de, ji = metrics["throughput"], metrics["loss"], metrics["delay"], metrics["jitter"]
    mq = metrics.get("mqtt") or {}
    w.writerow(["1. SUMMARY"])
    w.writerow(["Laporan", f"{identitas_proyek.NAMA_VERSI} — " + filename])
    w.writerow(["Penyusun", f"{identitas_proyek.PENGEMBANG} — NIM "
                f"{identitas_proyek.NIM_PENGEMBANG} ({identitas_proyek.KELAS}, "
                f"{identitas_proyek.PROGRAM_STUDI}, {identitas_proyek.KAMPUS})"])
    w.writerow(["Aplikasi", identitas_proyek.NAMA_TERINTEGRASI_VERSI])
    w.writerow(["Waktu analisis", analysis_time])
    w.writerow(["Format file (signature)", meta.get("label", "-")])
    w.writerow(["Jumlah paket (seluruh trafik)", metrics["packets"]])
    w.writerow(["Total byte (seluruh trafik)", metrics["bytes"]])
    w.writerow(["Durasi capture (s)", _num_cell(metrics["duration_s"])])
    w.writerow(["Sumber data throughput (V15)", mq.get("mode_label") or "MQTT — Semua Paket MQTT (Default)"])
    w.writerow(["Jumlah paket sumber throughput", mq.get("packets", 0)])
    w.writerow(["Total byte frame sumber throughput", mq.get("bytes", 0)])
    w.writerow(["Durasi pengamatan throughput (s)", _num_cell(mq.get("duration_s"))])
    w.writerow(["Kapasitas link digunakan",
                (f"{tp.get('capacity_human') or ''} ({_id(tp['capacity_bps'],0)} bps) — "
                 f"{tp.get('bandwidth_source') or ''}") if tp["capacity_bps"] else
                "Belum tersedia — " + konfigurasi_proyek.PESAN_BANDWIDTH_BELUM_ADA])
    w.writerow([])
    w.writerow(["Parameter", "Nilai Hasil", "Satuan", "Kategori TIPHON", "Indeks"])
    w.writerow(["Throughput", _num_cell(tp["bps"]), "bps", tp["category"] or "Belum dapat ditentukan",
                tp["index"] if tp["index"] else "-"])
    w.writerow(["Packet Loss", _num_cell(lo["pct"]), "%", lo["category"] or "-", lo["index"] if lo["index"] else "-"])
    w.writerow(["Delay (rata-rata)", _num_cell(de["avg_ms"]), "ms", de["category"] or "-", de["index"] if de["index"] else "-"])
    w.writerow(["Jitter (rata-rata)", _num_cell(ji["avg_ms"]), "ms", ji["category"] or "-", ji["index"] if ji["index"] else "-"])
    w.writerow(["Catatan", "Nilai pada bagian 2-4 di bawah adalah rincian perhitungan "
               "dari parameter di atas; seluruh angka berasal dari file yang sama."])
    w.writerow([])


# ---------------------------------------------------------------------------
# Bagian 2 — THROUGHPUT
# ---------------------------------------------------------------------------
def _bagian_throughput(w, metrics):
    tp = metrics["throughput"]
    mq = metrics.get("mqtt") or {}
    mode = tp.get("mode") or "mqtt"
    if mode == "all":
        nama_data = "Semua Paket"
    else:
        nama_data = "Paket MQTT"
    w.writerow(["2. THROUGHPUT"])
    w.writerow(["RUMUS PERHITUNGAN THROUGHPUT"])
    w.writerow([qos_engine.rumus_throughput(mode)])
    w.writerow(["Keterangan variabel:"])
    w.writerow([f"- Total Byte {nama_data} = jumlah ukuran FRAME {('seluruh paket dalam file' if mode=='all' else 'seluruh paket MQTT yang terdeteksi')} ({_int(tp.get('mqtt_packets', 0))} paket), konsisten statistik Wireshark."])
    w.writerow(["- Faktor 8 = konversi byte ke bit (1 byte = 8 bit)."])
    w.writerow(["- Durasi Pengamatan = selisih timestamp paket pertama dan paket terakhir pada sumber data throughput (detik)."])
    w.writerow([])
    w.writerow(["Data yang digunakan"])
    w.writerow([f"Total data ({nama_data})", f"{_int(tp.get('mqtt_bytes', 0))} byte"])
    w.writerow(["Durasi pengamatan", f"{_num_cell(tp.get('mqtt_duration_s'))} detik"])
    w.writerow([f"Jumlah paket {nama_data}", _int(tp.get('mqtt_packets', 0))])
    w.writerow(["Kapasitas link (Alokasi Bandwidth User)",
                (f"{tp.get('capacity_human') or ''} ({_id(tp['capacity_bps'],0)} bps) — "
                 f"{tp.get('bandwidth_source') or ''}") if tp["capacity_bps"] else
                "Belum diisi — " + konfigurasi_proyek.PESAN_BANDWIDTH_BELUM_ADA])
    w.writerow([])
    if tp["bps"] is not None:
        bits = int(tp.get("mqtt_bytes") or 0) * 8
        w.writerow(["Proses perhitungan"])
        w.writerow(["Total bit", f"{_int(tp.get('mqtt_bytes', 0))} × 8 = {_int(bits)} bit"])
        w.writerow(["Throughput (bps)", f"{_int(bits)} / {_num_cell(tp.get('mqtt_duration_s'))} = {_num_cell(tp['bps'])} bps"])
        w.writerow(["Throughput (Kbps)", _num_cell(tp["kbps"]) + " Kbps"])
        w.writerow(["Throughput (Mbps)", _num_cell(tp["mbps"]) + " Mbps"])
        if tp["pct"] is not None:
            w.writerow(["Persentase (Persamaan 2)",
                        f"({_num_cell(tp['bps'])} / {_id(tp['capacity_bps'],0)}) × 100% = {_num_cell(tp['pct'])}%"])
            w.writerow(["Kategori TIPHON (Tabel 1 jurnal)", tp["category"] or qos_engine.STATUS_TANPA_DASAR,
                        "Indeks", tp["index"] if tp["index"] else "-"])
        else:
            w.writerow(["Persentase & kategori", "Belum dapat ditentukan — kapasitas link belum diisi. "
                        + konfigurasi_proyek.PESAN_BANDWIDTH_BELUM_ADA
                        + " Nilai bps tidak boleh langsung dibandingkan dengan persentase Tabel 1 jurnal."])
    else:
        w.writerow(["STATUS: THROUGHPUT TIDAK DAPAT DIHITUNG"])
        if tp.get("mqtt_packets", 0) == 0:
            w.writerow(["Alasan", ("Tidak ada paket pada file ini."
                                   if mode == "all" else
                                   "Tidak ada paket MQTT pada file ini — pilih sumber "
                                   "'Tanpa Filter Paket Data — Semua Paket' bila throughput ingin dihitung "
                                   "dari semua paket, atau capture trafik MQTT terlebih dahulu.")])
        else:
            w.writerow(["Alasan", "Durasi pengamatan atau total byte tidak valid."])
        w.writerow(["Catatan", "Angka tidak dikarang agar tidak menyesatkan laporan."])
    w.writerow(["Referensi", qos_engine.REFERENSI_THROUGHPUT])
    w.writerow([])


# ---------------------------------------------------------------------------
# Bagian 3 — PACKET LOSS
# ---------------------------------------------------------------------------
def _bagian_loss(w, metrics):
    lo = metrics["loss"]
    w.writerow(["3. PACKET LOSS"])
    w.writerow(["RUMUS PERHITUNGAN PACKET LOSS"])
    w.writerow([qos_engine.RUMUS_PARAMETER["loss"]])
    w.writerow(["Keterangan variabel:"])
    w.writerow(["- Jumlah Paket Dikirim = jumlah paket yang dikirim pengirim (acuan)."])
    w.writerow(["- Jumlah Paket Hilang = Paket Dikirim − Paket Diterima."])
    w.writerow([])
    if lo["mode"] == "manual" and lo["pct"] is not None:
        w.writerow(["Metode", "Dihitung dari data pengirim vs penerima (input manual)."])
        w.writerow(["Jumlah Paket Dikirim", lo["sent"]])
        w.writerow(["Jumlah Paket Diterima", lo["received"]])
        w.writerow(["Jumlah Paket Hilang", lo["lost"]])
        w.writerow(["Proses", f"({_int(lo['lost'])} / {_int(lo['sent'])}) × 100% = {_num_cell(lo['pct'])}%"])
        w.writerow(["Packet Loss (%)", _num_cell(lo["pct"])])
        w.writerow(["Kategori TIPHON", lo["category"] or "-", "Indeks", lo["index"] if lo["index"] else "-"])
    elif lo["mode"] == "indikator":
        w.writerow(["Metode", "ESTIMASI dari indikator capture satu titik — BUKAN packet loss end-to-end."])
        w.writerow(["Indikator lost segment", lo["lost_indicators"]])
        w.writerow(["Total paket acuan", metrics["packets"]])
        w.writerow(["Perkiraan (%)", f"({_int(lo['lost_indicators'])} / {_int(metrics['packets'])}) × 100% = {_num_cell(lo['pct'])}%"])
        w.writerow(["Packet Loss — estimasi (%)", _num_cell(lo["pct"])])
        w.writerow(["Kategori TIPHON", lo["category"] or "-", "Indeks", lo["index"] if lo["index"] else "-"])
        w.writerow(["Catatan penting", "Aplikasi tidak menganggap setiap paket yang tidak terlihat sebagai paket "
                    "hilang tanpa dasar. Angka ini indikator dari teks Info Wireshark (lost segment) pada satu "
                    "titik capture; packet loss end-to-end sesuai rumus memerlukan data pengirim vs penerima "
                    "(input manual)."])
    else:
        w.writerow(["STATUS: PACKET LOSS TIDAK DAPAT DIHITUNG"])
        w.writerow(["Alasan", "Data pengirim vs penerima tidak tersedia pada file capture satu titik; "
                    "isi input manual jumlah paket dikirim/diterima bila angkanya diketahui."])
    w.writerow([])


# ---------------------------------------------------------------------------
# Bagian 4 — DELAY & JITTER (rumus + tabel + ringkasan)
# ---------------------------------------------------------------------------
HEADER_DJ = ["No", "Time", "", "", "time 2", "time 1", "delay", "", "delay 1", "delay 2", "jitter"]


def _bagian_delay_jitter(w, metrics, rows):
    de, ji = metrics["delay"], metrics["jitter"]
    tbl, summary = qos_engine.tabel_delay_jitter(rows)

    w.writerow(["4. DELAY & JITTER"])
    w.writerow([])
    w.writerow(["RUMUS PERHITUNGAN DELAY"])
    w.writerow(["Delay = (Time 2 - Time 1) × 1000"])
    w.writerow(["Keterangan:"])
    w.writerow(["- Time 2 adalah waktu kedatangan paket berikutnya."])
    w.writerow(["- Time 1 adalah waktu kedatangan paket sebelumnya (sama dengan kolom Time pada baris ini)."])
    w.writerow(["- Faktor 1000 digunakan untuk mengonversi detik menjadi milidetik."])
    w.writerow(["- Hasil dinyatakan dalam milidetik (ms). Baris pertama memiliki delay (paket #1 → #2); "
                "baris terakhir tidak memiliki paket berikutnya sehingga kolom delay-nya kosong."])
    w.writerow([])
    w.writerow(["RUMUS PERHITUNGAN JITTER"])
    w.writerow(["Jitter = ABS(Delay 2 - Delay 1)"])
    w.writerow(["Keterangan:"])
    w.writerow(["- Delay 2 adalah nilai Delay berikutnya (baris ini)."])
    w.writerow(["- Delay 1 adalah nilai Delay sebelumnya (baris sebelumnya)."])
    w.writerow(["- ABS digunakan untuk mendapatkan selisih absolut."])
    w.writerow(["- Hasil dinyatakan dalam milidetik (ms). Baris pertama tidak memiliki nilai Delay "
                "sebelumnya sehingga jitter-nya kosong (bukan angka buatan)."])
    w.writerow([])
    w.writerow(["RUMUS TOTAL DAN RATA-RATA"])
    w.writerow(["Total Delay = Σ seluruh Delay valid"])
    w.writerow(["Average Delay = Total Delay / Jumlah sampel Delay valid"])
    w.writerow(["Total Jitter = Σ seluruh Jitter valid"])
    w.writerow(["Average Jitter = Total Jitter / Jumlah sampel Jitter valid"])
    w.writerow(["Catatan", "Sel kosong (nilai yang tidak tersedia) TIDAK ikut dijumlahkan; "
                "jumlah sampel hanya menghitung nilai valid yang benar-benar tersedia."])
    w.writerow([])
    w.writerow(["TABEL PERHITUNGAN DELAY & JITTER — format file referensi 1552(2).csv "
                "(kolom kosong = pemisah; sel kosong = nilai tidak tersedia)"])
    w.writerow(HEADER_DJ)
    for t in tbl:
        w.writerow([
            t["no"],
            _num_cell(t["time_s"]),
            "", "",
            _num_cell(t["time2"]),
            _num_cell(t["time1"]),
            _num_cell(t["delay_ms"]),
            "",
            _num_cell(t["delay1"]),
            _num_cell(t["delay2"]),
            _num_cell(t["jitter_ms"]),
        ])
    w.writerow([])
    w.writerow(["RINGKASAN DELAY & JITTER — dihitung dari tabel perhitungan di atas"])
    w.writerow(["Parameter", "Jumlah Sampel Valid", "Total (ms)", "Rata-rata (ms)"])
    w.writerow(["Delay", summary["delay_n"], _num_cell(summary["delay_sum_ms"]),
                _num_cell(summary["delay_avg_ms"])])
    w.writerow(["Jitter", summary["jitter_n"], _num_cell(summary["jitter_sum_ms"]),
                _num_cell(summary["jitter_avg_ms"])])
    w.writerow([])
    w.writerow(["Proses perhitungan ringkasan"])
    w.writerow(["Total Delay", f"Σ seluruh {_int(summary['delay_n'])} Delay valid = "
                f"{_num_cell(summary['delay_sum_ms'])} ms"])
    w.writerow(["Average Delay", f"{_num_cell(summary['delay_sum_ms'])} / {_int(summary['delay_n'])} = "
                f"{_num_cell(summary['delay_avg_ms'])} ms"])
    w.writerow(["Total Jitter", f"Σ seluruh {_int(summary['jitter_n'])} Jitter valid = "
                f"{_num_cell(summary['jitter_sum_ms'])} ms"])
    w.writerow(["Average Jitter", f"{_num_cell(summary['jitter_sum_ms'])} / {_int(summary['jitter_n'])} = "
                f"{_num_cell(summary['jitter_avg_ms'])} ms"])
    w.writerow(["Kategori TIPHON Delay", de["category"] or "-",
                "Indeks", de["index"] if de["index"] else "-"])
    w.writerow(["Kategori TIPHON Jitter", ji["category"] or "-",
                "Indeks", ji["index"] if ji["index"] else "-"])
    w.writerow(["Nilai rata-rata di Dashboard/PDF", f"Delay = {_num_cell(de['avg_ms'])} ms; "
                f"Jitter = {_num_cell(ji['avg_ms'])} ms — SAMA dengan rata-rata pada tabel di atas "
                "(satu sumber perhitungan: qos_engine)."])
    w.writerow([])


# ---------------------------------------------------------------------------
# Bagian 5 — MATRIKS TIPHON
# ---------------------------------------------------------------------------
def _bagian_matriks(w, metrics):
    w.writerow(["5. MATRIKS TIPHON"])
    w.writerow(["Acuan klasifikasi Packet Loss, Delay & Jitter (Matriks TIPHON — "
                "senada dengan Tabel 2, 3 & 4 jurnal Saskara et al., 2024; nilai "
                "matriks dipertahankan apa adanya):"])
    w.writerow(["Kategori", "Indeks", "Packet Loss (%)", "Delay (ms)", "Jitter (ms)"])
    for r in qos_engine.TIPHON_MATRIX:
        w.writerow([r["kategori"], r["indeks"], r["loss"], r["delay"], r["jitter"]])
    w.writerow([])
    w.writerow(["Acuan klasifikasi Throughput (Tabel 1 jurnal Saskara et al., 2024, hlm. 53):"])
    w.writerow(["Kategori", "Indeks", "Throughput (%)"])
    for r in qos_engine.TABEL1_THROUGHPUT_JURNAL:
        w.writerow([r["kategori"], r["indeks"], r["nilai"]])
    w.writerow([])
    tp, lo, de, ji = metrics["throughput"], metrics["loss"], metrics["delay"], metrics["jitter"]
    w.writerow(["HASIL KLASIFIKASI ANALISIS INI"])
    w.writerow(["Parameter", "Hasil", "Indeks", "Kategori"])
    w.writerow(["Throughput", _num_cell(tp["bps"]) + " bps" if tp["bps"] is not None else "-",
                tp["index"] if tp["index"] else "-", tp["category"] or "Belum dapat ditentukan"])
    w.writerow(["Packet Loss", _num_cell(lo["pct"]) + "%" if lo["pct"] is not None else "-",
                lo["index"] if lo["index"] else "-", lo["category"] or "-"])
    w.writerow(["Delay", _num_cell(de["avg_ms"]) + " ms" if de["avg_ms"] is not None else "-",
                de["index"] if de["index"] else "-", de["category"] or "-"])
    w.writerow(["Jitter", _num_cell(ji["avg_ms"]) + " ms" if ji["avg_ms"] is not None else "-",
                ji["index"] if ji["index"] else "-", ji["category"] or "-"])
    w.writerow([])


# ---------------------------------------------------------------------------
# Bagian 6 — RAW DATA
# ---------------------------------------------------------------------------
def _bagian_raw(w, rows):
    w.writerow(["6. RAW DATA"])
    w.writerow(["Data mentah hasil pembacaan file + kolom Delay/Jitter hasil perhitungan "
                "(sama dengan Download CSV Data Mentah):"])
    w.writerow(["No.", "Time (s)", "Source", "Destination", "Protocol",
                "Length (bytes)", "MQTT", "Delay (ms)", "Jitter (ms)", "Info"])
    for r in rows:
        w.writerow([r["no"],
                    _num_cell(r["time_s"]),
                    r["src"], r["dst"], r["protocol"], r["length"],
                    r.get("mqtt", ""),
                    _num_cell(r["delay_ms"]),
                    _num_cell(r["jitter_ms"]),
                    r.get("info", "")])
    w.writerow([])


# ---------------------------------------------------------------------------
# Perakit utama
# ---------------------------------------------------------------------------
def build_csv_hasil(rows, metrics, meta, filename, analysis_time=None):
    """Bangun seluruh isi 'Download CSV Hasil QoS' V15 (6 bagian + rumus).

    Return io.BytesIO (UTF-8 BOM + CRLF + delimiter titik-koma) siap
    dikirim sebagai file unduhan.
    """
    analysis_time = analysis_time or datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    out = io.StringIO()
    w = csv_mod.writer(out, delimiter=";", lineterminator="\r\n")

    _bagian_summary(w, metrics, meta, filename, analysis_time)
    _bagian_throughput(w, metrics)
    _bagian_loss(w, metrics)
    _bagian_delay_jitter(w, metrics, rows)
    _bagian_matriks(w, metrics)
    _bagian_raw(w, rows)

    bio = io.BytesIO(out.getvalue().encode("utf-8-sig"))
    bio.seek(0)
    return bio
