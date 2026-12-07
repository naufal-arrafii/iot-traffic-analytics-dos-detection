# -*- coding: utf-8 -*-
"""
konfigurasi_proyek.py — Kapasitas Link MINT QoS Analyzer V11
============================================================
Developed by Steven Chandra Wijaya — MINT QoS Analyzer

PERUBAHAN V11:
  * VERSI_APLIKASI kini mengambil dari identitas_proyek (sumber versi
    terpusat) sehingga tidak ada lagi label versi yang berbeda antar modul.
  * Fitur analisis, parsing bandwidth manual, dan format kapasitas
    dipertahankan persis seperti V10.

PERUBAHAN V10 FIXED (riwayat):
  * FITUR KONFIGURASI BANDWIDTH PERMANEN DIHAPUS. Tidak ada lagi menu
    "Konfigurasi Jaringan", file konfigurasi_jaringan.json, dan fungsi
    simpan/hapus/baca konfigurasi tersimpan.
  * Kapasitas link / bandwidth kini HANYA berasal dari input manual pada
    halaman "Analisis QoS"
    [REVISI V11: halaman Monitoring QoS Realtime dihapus — fitur realtime
    tidak ada lagi] (nilai + satuan Kbps/Mbps/Gbps). Nilai dipakai langsung
    untuk analisis saat itu dan TIDAK disimpan.
  * Fungsi yang tersisa hanyalah utilitas parsing/format yang benar-benar
    dipakai: parse input manual, format kapasitas, dan konstanta identitas.

Persamaan yang memakai nilai ini (jurnal Saskara et al., 2024, JATI
Vol. 14 No. 1, Persamaan 2, hlm. 54):

    Persentase Throughput = (Throughput / Alokasi Bandwidth User) × 100%

Bila input manual dikosongkan:
  - Aplikasi tetap menampilkan throughput aktual (bps/Kbps/Mbps).
  - Persentase throughput dan kategori (Tabel 1 jurnal) TIDAK ditampilkan,
    digantikan penjelasan jujur bahwa kapasitas link harus diisi — aplikasi
    TIDAK pernah menebak kategori bagus/jelek tanpa dasar hitung.

Konversi satuan (desimal, konsisten dengan jurnal):
  1 Kbps = 1.000 bps · 1 Mbps = 1.000.000 bps · 1 Gbps = 1.000.000.000 bps
"""

import math

from . import identitas_proyek

# Identitas proyek yang tampil pada aplikasi & laporan Excel.
# V11: satu sumber versi terpusat (identitas_proyek.py) — tidak ditulis manual.
NAMA_PROYEK = "MINT — IoT Traffic Analytics"
PENGEMBANG = identitas_proyek.PENGEMBANG
VERSI_APLIKASI = identitas_proyek.VERSI_APLIKASI
NAMA_VERSI = identitas_proyek.NAMA_VERSI

# Sumber bandwidth (label transparansi yang tampil di hasil analisis).
SUMBER_MANUAL = "Input manual pada halaman Analisis QoS"

# Pesan wajib saat kapasitas link belum tersedia (V10: input manual saja).
PESAN_BANDWIDTH_BELUM_ADA = ("isi nilai Kapasitas Link pada halaman Analisis QoS; "
                             "bandwidth tidak lagi tersimpan permanen sejak V10.")

SATUAN_BPS = {"Kbps": 1_000.0, "Mbps": 1_000_000.0, "Gbps": 1_000_000_000.0}
CATATAN_KONFIGURASI = (
    "Masukkan kapasitas bandwidth sesuai alokasi atau kapasitas link jaringan "
    "yang benar-benar digunakan saat pengujian. Gunakan nilai berdasarkan "
    "konfigurasi jaringan atau informasi dari administrator jaringan. Jangan "
    "menggunakan nilai perkiraan.")


def parse_bandwidth_manual(value_str, unit_str):
    """Parser input bandwidth manual (halaman Analisis QoS).

    Return (bps, None) bila valid, atau (None, pesan_error) bila tidak.
    Menerima koma maupun titik sebagai pemisah desimal ("1,5" = 1.5).
    Konversi: 1 Kbps = 1.000 bps; 1 Mbps = 1.000.000 bps; 1 Gbps =
    1.000.000.000 bps.
    """
    s = str(value_str or "").strip()
    if not s:
        return None, ("Nilai bandwidth kosong. Isi nilai bandwidth (atau kosongkan "
                      "untuk analisis tanpa persentase throughput).")
    try:
        val = float(s.replace(",", "."))
    except (TypeError, ValueError):
        return None, f"Nilai bandwidth '{s}' bukan angka yang valid. Contoh benar: 1, 5, 10, 100."
    if val != val or math.isinf(val):
        return None, "Nilai bandwidth tidak valid."
    if val <= 0:
        return None, "Nilai bandwidth harus lebih besar dari 0."
    unit = str(unit_str or "").strip()
    if unit not in SATUAN_BPS:
        return None, "Satuan harus Kbps, Mbps, atau Gbps."
    return val * SATUAN_BPS[unit], None


def format_kapasitas(bps):
    """Format kapasitas bps menjadi teks manusiawi gaya Indonesia.

    Contoh: 1.000.000 -> "1 Mbps"; 5.500.000 -> "5,5 Mbps";
    224.544,933 bps tetap paling pas sebagai bps bila di bawah 1 Kbps.
    """
    if bps is None:
        return "—"
    b = float(bps)
    for factor, unit in ((1_000_000_000.0, "Gbps"), (1_000_000.0, "Mbps"), (1_000.0, "Kbps")):
        if b >= factor:
            v = b / factor
            s = f"{v:,.3f}"
            s = s.rstrip("0").rstrip(".")
            s = s.replace(",", "@").replace(".", ",").replace("@", ".")
            return f"{s} {unit}"
    return f"{fmt_id_bps(b)} bps"


def fmt_id_bps(b):
    """Angka gaya Indonesia untuk nilai bps kecil (pembantu format_kapasitas)."""
    s = f"{b:,.3f}".rstrip("0").rstrip(".")
    return s.replace(",", "@").replace(".", ",").replace("@", ".")

# ---------------------------------------------------------------------------
# V15: FITUR JARAK PENGUJIAN DIHAPUS SELURUHNYA sesuai permintaan.
# Konstanta JARAK_DIUKURUNG dan fungsi jarak_label() dari V14 tidak ada lagi;
# pembedaan dataset cukup berdasarkan nama file atau dokumentasi pengujian.
# ---------------------------------------------------------------------------
