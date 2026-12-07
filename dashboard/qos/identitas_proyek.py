# -*- coding: utf-8 -*-
"""
identitas_proyek.py — Identitas resmi proyek MINT QoS Analyzer V17
==================================================================
Dipakai oleh halaman Tentang, header aplikasi, dan oleh pembuat laporan PDF
laporan analisis file (REVISI V11: laporan monitoring realtime dihapus
bersama fitur Monitoring QoS Realtime).

SUMBER VERSI TERPUSAT (V17):
  Semua label versi aplikasi yang tampil di UI, export CSV, dan PDF
  membaca konstanta di file ini — tidak ada lagi versi yang ditulis manual
  di banyak tempat (audit V10 menemukan label V7/V8/10.0 bercampur).

BARU V17 (PENYELARASAN REFERENSI & PERBAIKAN LAPORAN PDF):
  * Referensi yang ditampilkan menjadi DUA jurnal (Saskara et al., 2024;
    Ridwan, Solehudin & Rozikin, 2024) — ETSI TR 101 329 dan Akbar et al.
    (2023) dihapus dari seluruh tampilan (halaman Referensi, Matriks,
    laporan PDF, catatan Excel/CSV). Nilai matriks klasifikasi TIDAK diubah.
  * Laporan PDF dirapikan: label Bagian 4 tidak lagi bertabrakan dengan
    kolom nilai, bagian "7. Rumus dan Contoh Substitusi Angka" DIHAPUS dari
    PDF (fitur Detail Perhitungan & Contoh Perhitungan Manual di aplikasi
    TETAP ADA), halaman Contoh Perhitungan Throughput memakai font isi
    laporan (Times, hitam), catatan grafik disederhanakan, Keterbatasan
    Pengukuran menjadi satu paragraf, dan daftar referensi hanya 2 jurnal.

BARU V16 (DOWNLOAD EXCEL HASIL QoS — FORMULA AKTIF):
  * Tombol Download Excel (Hasil QoS) dikembalikan dalam format .xlsx
    multi-sheet (Summary, Throughput, Packet Loss, Delay, Jitter, Matriks
    TIPHON, Raw Data) — sheet DELAY dan JITTER terpisah dengan susunan
    11 kolom persis file referensi 1552(2).csv dan FORMULA Excel AKTIF
    (Delay = (Time 2 − Time 1) × 1000; Jitter = ABS(Delay 2 − Delay 1);
    Total/Average = SUM/AVERAGE), bukan angka statis. Menggantikan tombol
    CSV Hasil QoS pada UI (endpoint summary-csv tetap tersedia).

ATURAN KEBENARAN DATA (WAJIB — academic integrity):
  - Hanya data yang benar-benar dikonfirmasi boleh ditampilkan.
  - Nama anggota & NIM dibaca dari file "identitas_proyek.json" di folder
    aplikasi. Bila belum diisi, laporan TIDAK mengarang nama/NIM dan hanya
    menampilkan pengembang yang tercantum pada konfigurasi proyek.
  - Dosen/PIC juga dibaca dari identitas_proyek.json; bila kosong, baris
    "Dosen/PIC" dilewati (tidak diganti teks palsu).
  - Logo PNJ hanya disertakan bila file resmi static/logo_pnj.png tersedia;
    aplikasi tidak pernah membuat logo tiruan.

Isi identitas_proyek.json yang didukung:
{
  "anggota": [
    {"nama": "Nama Anggota 1", "nim": "NIM1"}
  ],
  "dosen_pic": "Nama Dosen/PIC"
}

File JSON bersifat opsional; aplikasi tetap berjalan normal tanpa file itu.
"""

import json
import os
from datetime import datetime

# Identitas aplikasi (terkonfirmasi — konsisten dengan konfigurasi_proyek.py)
NAMA_APLIKASI = "MINT QoS Analyzer"
NAMA_TERINTEGRASI = "MINT Dashboard + QoS Web Analyzer"
VERSI_APLIKASI = "17.0"
VERSI_TAMPIL = "V17"                       # label pendek yang tampil di UI
LABEL_VERSI = "V17"                        # label lengkap yang tampil di UI
NAMA_VERSI = f"{NAMA_APLIKASI} {VERSI_TAMPIL}"                  # MINT QoS Analyzer V17
NAMA_TERINTEGRASI_VERSI = f"{NAMA_TERINTEGRASI} {VERSI_TAMPIL}"  # MINT Dashboard + QoS Web Analyzer V17
PENGEMBANG = "Steven Chandra Wijaya"
NIM_PENGEMBANG = "2407421003"

# Identitas institusi & proyek (terkonfirmasi pada permintaan upgrade)
INSTITUSI = "Kementerian Pendidikan Tinggi, Sains, dan Teknologi"
KAMPUS = "Politeknik Negeri Jakarta"
JURUSAN = "Jurusan Teknik Informatika dan Komputer"
PROGRAM_STUDI = "Program Studi Teknik Multimedia dan Jaringan"
KELAS = "TMJ 5A"
KELOMPOK = "Kelompok 7"
KELOMPOK_NOMOR = "7"

# Baris kop surat resmi (diambil PERSIS dari dokumen resmi PNJ yang
# diberikan pengguna — "contoh surat" — bukan identitas karangan).
KOP_INSTANSI_1 = "KEMENTERIAN PENDIDIKAN TINGGI, SAINS,"
KOP_INSTANSI_2 = "DAN TEKNOLOGI"
KOP_KAMPUS = "POLITEKNIK NEGERI JAKARTA"
KOP_ALAMAT = "Jalan Prof. DR. G.A. Siwabessy, Kampus UI, Depok 16425"
KOP_TELEPON = "Telepon (021) 7270036, Hunting, Fax (021) 7270034"
KOP_LAMAN = "Laman: http://www.pnj.ac.id , Pos-el : humas@pnj.ac.id"

_JSON_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "identitas_proyek.json")

_LOGO_CANDIDATES = [
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "static", "logo_pnj.png"),
]


def baca_identitas_tambahan():
    """Baca anggota (nama+NIM) dan dosen/PIC dari identitas_proyek.json.

    Return (list_anggota, dosen_pic). Tidak pernah mengarang data: bila
    file tidak ada / kosong / tidak valid, return ([], "").
    """
    try:
        with open(_JSON_FILE, encoding="utf-8") as f:
            d = json.load(f)
    except Exception:
        return [], ""
    anggota = []
    if isinstance(d.get("anggota"), list):
        for a in d["anggota"]:
            if isinstance(a, dict):
                nama = str(a.get("nama") or "").strip()
                nim = str(a.get("nim") or "").strip()
                if nama:
                    anggota.append({"nama": nama, "nim": nim})
    dosen = str(d.get("dosen_pic") or "").strip()
    return anggota, dosen


def logo_pnj_path():
    """Path logo resmi PNJ bila tersedia (file resmi dari pengguna), else None."""
    for p in _LOGO_CANDIDATES:
        if os.path.isfile(p) and os.path.getsize(p) > 0:
            return p
    return None


def blok_identitas_pdf():
    """Baris identitas untuk bagian identitas laporan PDF.

    Data hanya yang terkonfirmasi: institusi, kampus, jurusan, prodi,
    kelas, kelompok, pengembang, anggota (bila terisi), dosen/PIC (bila
    terisi). Tidak ada baris karangan.
    """
    anggota, dosen = baca_identitas_tambahan()
    rows = [
        ("Kelas", KELAS),
        ("Kelompok", KELOMPOK),
    ]
    if anggota:
        for a in anggota:
            rows.append((f"Anggota — {a['nama']}", a["nim"] or "NIM belum diisi"))
    rows.append(("Analisis oleh", PENGEMBANG))
    if dosen:
        rows.append(("Dosen/PIC", dosen))
    return rows


def identitas_penyusun_pdf():
    """Identitas penyusun laporan PDF (urutan formal sesuai permintaan):

    Nama, NIM, Program Studi, Jurusan, Kelas, Kelompok, Institusi.
    Nama & NIM dibaca dari identitas_proyek.json bila terisi (data yang
    benar-benar dikonfirmasi); bila kosong, dipakai identitas pengembang
    yang tercantum pada konfigurasi proyek — tanpa mengarang NIM.
    """
    anggota, _dosen = baca_identitas_tambahan()
    if anggota:
        nama = anggota[0]["nama"]
        nim = anggota[0]["nim"] or "—"
    else:
        nama, nim = PENGEMBANG, "—"
    return [
        ("Nama", nama),
        ("NIM", nim),
        ("Program Studi", PROGRAM_STUDI.replace("Program Studi ", "")),
        ("Jurusan", JURUSAN.replace("Jurusan ", "")),
        ("Kelas", KELAS),
        ("Kelompok", KELOMPOK),
        ("Institusi", KAMPUS),
    ]


def tanggal_laporan_id(dt=None):
    """Tanggal laporan gaya Indonesia panjang, contoh: '20 November 2026'."""
    bulan = {1: "Januari", 2: "Februari", 3: "Maret", 4: "April", 5: "Mei",
             6: "Juni", 7: "Juli", 8: "Agustus", 9: "September",
             10: "Oktober", 11: "November", 12: "Desember"}
    dt = dt or datetime.now()
    return f"{dt.day} {bulan[dt.month]} {dt.year}"
