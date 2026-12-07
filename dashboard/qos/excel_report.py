# -*- coding: utf-8 -*-
"""
excel_report.py — Pembuat laporan Excel untuk MINT QoS Analyzer
===============================================================
Developed by Steven Chandra Wijaya — MINT Dashboard + QoS Web Analyzer
Kelompok MINT — IoT Traffic Analytics

Workbook 7 sheet (openpyxl) — Download Excel (Hasil QoS) V16:
  1. SUMMARY         — identitas, ringkasan hasil, kategori & indeks TIPHON, kesimpulan
  2. THROUGHPUT      — rumus, data, tahapan, rumus Excel asli, persentase (Persamaan 2),
                       kategori Tabel 1 jurnal Saskara et al. (2024) — sumber data 2 opsi V15
  3. PACKET LOSS     — mode manual/indikator, rumus, tahapan, catatan keterbatasan
  4. DELAY           — tabel 11 kolom PERSIS file referensi 1552.csv (No | Time | | |
                       time 2 | time 1 | delay | | delay 1 | delay 2 | jitter) dengan
                       FORMULA Excel AKTIF: delay =(E−F)*1000, delay 1, delay 2, jitter,
                       plus Total/Rata-rata SUM/AVERAGE/COUNT aktif di bawah tabel
  5. JITTER          — sheet TERPISAH dari Delay, susunan tabel sama; formula aktif
                       Jitter = ABS(Delay 2 − Delay 1) mengacu ke sel kolom delay
  6. MATRIKS TIPHON  — Tabel 1 throughput jurnal + matriks acuan laporan + hasil + aturan
  7. RAW DATA        — data paket yang berhasil dibaca + kolom Delay/Jitter (dengan filter & freeze)

Desain: header berwarna profesional, border penuh, freeze panes, auto filter,
format angka benar, dan rumus Excel asli pada kolom perhitungan. Workbook
diatur fullCalcOnLoad agar Microsoft Excel menghitung ulang seluruh formula
saat file dibuka.
"""

import io
import math
from datetime import datetime

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

from .qos_engine import (fmt_id, TIPHON_MATRIX, OUT_OF_RANGE, TABEL1_THROUGHPUT_JURNAL,
                        REFERENSI_THROUGHPUT, REFERENSI_HALAMAN_THROUGHPUT,
                        CATATAN_RENTANG_TABEL1, RUMUS_PARAMETER, STATUS_TANPA_DASAR,
                        rumus_throughput, TP_MODE_LABELS)
from . import konfigurasi_proyek
from . import identitas_proyek

try:                                   # modul MQTT (dipakai laporan pengujian MQTT)
    from .mqtt_engine import REFERENSI_MQTT
except ImportError:                    # aman bila modul MQTT belum ada
    REFERENSI_MQTT = ""

MAX_SHEET_ROWS = 20_000   # batas baris per tabel agar file tetap ringan & cepat dibuka

# ---------------------------------------------------------------------------
# Palet warna profesional (identitas MINT: hijau)
# ---------------------------------------------------------------------------
C_TITLE_BG = "0F3D2E"      # hijau gelap untuk bar judul
C_HEADER_BG = "1B7A57"     # hijau header tabel
C_SUB_BG = "D6EAE0"        # hijau muda untuk sub-header
C_ALT_BG = "F2F8F4"        # garis selang-seling sangat lembut
C_BORDER = "9DB8AB"        # warna border
C_NOTE_BG = "FFF8E7"       # kotak catatan lembut
C_TEXT_DARK = "1A2E24"

CAT_STYLE = {
    "Sangat Bagus": ("C6EFCE", "006100"),
    "Sangat bagus": ("C6EFCE", "006100"),   # penamaan Tabel 1 jurnal
    "Bagus": ("E2EFDA", "375623"),
    "Sedang": ("FFF2CC", "9C6500"),
    "Buruk": ("FFC7CE", "9C0006"),
    "Jelek": ("FFC7CE", "9C0006"),          # penamaan Tabel 1 jurnal
    OUT_OF_RANGE: ("FDE9D9", "B47713"),
    "Belum dapat ditentukan": ("E8E8E8", "5A5A5A"),
    STATUS_TANPA_DASAR: ("E8E8E8", "5A5A5A"),
}


def _cat_fill(cat):
    bg, fg = CAT_STYLE.get(cat, ("E8E8E8", "5A5A5A"))
    return PatternFill("solid", fgColor=bg), fg


# ---------------------------------------------------------------------------
# Style helpers
# ---------------------------------------------------------------------------
THIN = Side(style="thin", color=C_BORDER)
MEDIUM = Side(style="medium", color="6E9484")
BORDER_ALL = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
BORDER_BOX = Border(left=MEDIUM, right=MEDIUM, top=MEDIUM, bottom=MEDIUM)

F_TITLE = Font(bold=True, size=15, color="FFFFFF", name="Calibri")
F_SUB_TITLE = Font(bold=True, size=10, color="FFFFFF", name="Calibri")
F_HEADER = Font(bold=True, size=10.5, color="FFFFFF", name="Calibri")
F_SUBHEAD = Font(bold=True, size=11, color=C_TEXT_DARK, name="Calibri")
F_LABEL = Font(bold=True, size=10.5, color=C_TEXT_DARK, name="Calibri")
F_BODY = Font(size=10.5, color=C_TEXT_DARK, name="Calibri")
F_MUTED = Font(size=10, color="5A6B62", name="Calibri")
F_BIG = Font(bold=True, size=13, color="0F3D2E", name="Calibri")

AL_LEFT = Alignment(horizontal="left", vertical="top", wrap_text=True)
AL_CENTER = Alignment(horizontal="center", vertical="center", wrap_text=True)
AL_RIGHT = Alignment(horizontal="right", vertical="center")


def _title_bar(ws, text, ncols, row=1):
    ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=ncols)
    c = ws.cell(row, 1, text)
    c.font = F_TITLE
    c.fill = PatternFill("solid", fgColor=C_TITLE_BG)
    c.alignment = Alignment(horizontal="left", vertical="center")
    for col in range(1, ncols + 1):
        cc = ws.cell(row, col)
        cc.fill = PatternFill("solid", fgColor=C_TITLE_BG)
        cc.border = BORDER_ALL
    ws.row_dimensions[row].height = 30


def _header_row(ws, row, headers, start_col=1):
    for i, h in enumerate(headers):
        c = ws.cell(row, start_col + i, h)
        c.font = F_HEADER
        c.fill = PatternFill("solid", fgColor=C_HEADER_BG)
        c.alignment = AL_CENTER
        c.border = BORDER_ALL
    ws.row_dimensions[row].height = 26


def _subhead(ws, row, text, ncols, start_col=1):
    ws.merge_cells(start_row=row, start_column=start_col, end_row=row,
                   end_column=start_col + ncols - 1)
    c = ws.cell(row, start_col, text)
    c.font = F_SUBHEAD
    c.fill = PatternFill("solid", fgColor=C_SUB_BG)
    c.alignment = Alignment(horizontal="left", vertical="center")
    for col in range(start_col, start_col + ncols):
        ws.cell(row, col).fill = PatternFill("solid", fgColor=C_SUB_BG)
        ws.cell(row, col).border = BORDER_ALL
    ws.row_dimensions[row].height = 20


def _note_row(ws, row, text, ncols, start_col=1):
    ws.merge_cells(start_row=row, start_column=start_col, end_row=row,
                   end_column=start_col + ncols - 1)
    c = ws.cell(row, start_col, text)
    c.font = F_BODY
    c.alignment = AL_LEFT
    for col in range(start_col, start_col + ncols):
        ws.cell(row, col).border = BORDER_ALL
        ws.cell(row, col).fill = PatternFill("solid", fgColor=C_NOTE_BG)
    # tinggi baris diperkirakan dari panjang teks
    est = max(1, math.ceil(len(text) / 110))
    ws.row_dimensions[row].height = max(16, 14 * est)


def _kv(ws, row, label, value, note=None, num_fmt=None, value_is_formula=False):
    """Baris label (A) | nilai (B) | keterangan (C) dengan border."""
    a = ws.cell(row, 1, label); a.font = F_LABEL; a.alignment = AL_LEFT; a.border = BORDER_ALL
    b = ws.cell(row, 2, value)
    b.font = F_BODY; b.alignment = AL_RIGHT if not isinstance(value, str) or value_is_formula else AL_LEFT
    b.border = BORDER_ALL
    if num_fmt:
        b.number_format = num_fmt
    if note is not None:
        c = ws.cell(row, 3, note); c.font = F_MUTED; c.alignment = AL_LEFT; c.border = BORDER_ALL
    else:
        c = ws.cell(row, 3, None); c.border = BORDER_ALL
    return row + 1


def _autofit(ws, widths, ncols):
    """widths: dict col_index -> width; sisanya default 14."""
    for i in range(1, ncols + 1):
        ws.column_dimensions[get_column_letter(i)].width = widths.get(i, 14)


def _human_size(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}".replace(".", ",")
        n /= 1024


# ---------------------------------------------------------------------------
# Builder utama
# ---------------------------------------------------------------------------
def build_excel(rows, metrics, meta, filename, filesize=None):
    wb = Workbook()

    n_rows = len(rows)
    raw_cap = min(n_rows, MAX_SHEET_ROWS)
    raw_first, raw_last = 3, 2 + raw_cap      # header RAW DATA di baris 2 (judul baris 1)

    _sheet_summary(wb, metrics, meta, filename, filesize)
    _sheet_throughput(wb, metrics, raw_first, raw_last, raw_cap, n_rows, filename)
    _sheet_loss(wb, metrics)
    _sheet_delay(wb, rows, metrics)
    _sheet_jitter(wb, rows, metrics)
    _sheet_matrix(wb, metrics)
    _sheet_raw(wb, rows)

    wb.active = 0
    try:                                   # V16: Excel/LibreOffice menghitung ulang
        wb.calculation.fullCalcOnLoad = True   # seluruh formula saat file dibuka
    except Exception:
        pass
    bio = io.BytesIO()
    wb.save(bio)
    bio.seek(0)
    return bio


# ---------------------------------------------------------------------------
# 1. SUMMARY
# ---------------------------------------------------------------------------
def _sheet_summary(wb, m, meta, filename, filesize):
    ws = wb.active
    ws.title = "SUMMARY"
    NC = 6
    _title_bar(ws, f"{identitas_proyek.NAMA_VERSI.upper()} — SUMMARY HASIL PENGUJIAN QoS "
                   "(ACUAN TIPHON)", NC)

    r = 3
    _subhead(ws, r, "IDENTITAS PROJECT", NC); r += 1
    r = _kv(ws, r, "Aplikasi", identitas_proyek.NAMA_TERINTEGRASI_VERSI,
            "Developed by " + identitas_proyek.PENGEMBANG)
    r = _kv(ws, r, "Penyusun", f"{identitas_proyek.PENGEMBANG} — NIM "
            f"{identitas_proyek.NIM_PENGEMBANG}", f"{identitas_proyek.KELAS} · "
            f"{identitas_proyek.PROGRAM_STUDI}")
    r = _kv(ws, r, "Kelompok", "MINT — IoT Traffic Analytics", "PBL Kelompok MINT")
    r = _kv(ws, r, "Topik PBL", "IoT Traffic Generator & Traffic Analyzer — Pengujian QoS berbasis TIPHON", "")
    r = _kv(ws, r, "Waktu analisis", datetime.now().strftime("%d/%m/%Y %H:%M:%S"), "")
    r = _kv(ws, r, "Nama file yang dianalisis", filename, "")
    r = _kv(ws, r, "Format file (dari signature)", meta.get("label", "-"),
            (meta.get("linktype_note") or "") if meta.get("linktype_note") else None)
    r = _kv(ws, r, "Ukuran file", _human_size(filesize or 0), "")
    # V15: fitur Jarak Pengujian dihapus — tidak ada lagi baris jarak pada export.
    mq = m.get("mqtt") or {}
    r = _kv(ws, r, "Jumlah paket (seluruh trafik)", f"{m['packets']:,}",
            f"{m['packets_no_ts']:,} tanpa timestamp" if m["packets_no_ts"] else "")
    r = _kv(ws, r, "Total bytes (seluruh trafik)", f"{m['bytes']:,}", "")
    r = _kv(ws, r, "Durasi capture (detik)", m["duration_s"] if m["duration_s"] is not None else "—", "timestamp terakhir − timestamp pertama", num_fmt="0.000000")
    mq_mode = mq.get("mode") or "mqtt"
    mq_nama = "Semua Paket" if mq_mode == "all" else "Paket MQTT"
    r = _kv(ws, r, "Sumber data throughput (V15)",
            mq.get("mode_label") or TP_MODE_LABELS.get(mq_mode,
            "MQTT — Semua Paket MQTT (Default)"),
            "2 opsi sejak V15; pilihan HANYA memengaruhi Throughput — Packet Loss, "
            "Delay, dan Jitter tetap dihitung atas seluruh trafik file.")
    r = _kv(ws, r, f"Jumlah paket sumber throughput ({mq_nama})", f"{mq.get('packets', 0):,}",
            (f"{mq.get('messages', 0):,} pesan MQTT" if mq_mode == "mqtt"
             else "seluruh paket yang tertangkap dalam file"))
    r = _kv(ws, r, "Total byte frame sumber throughput", f"{mq.get('bytes', 0):,}",
            "ukuran frame — konsisten statistik Wireshark")
    r = _kv(ws, r, "Durasi pengamatan throughput (detik)",
            mq.get("duration_s") if mq.get("duration_s") is not None else "—",
            "paket pertama s.d. terakhir pada sumber data throughput", num_fmt="0.000000")
    r += 1

    _subhead(ws, r, "HASIL PENGUJIAN", NC); r += 1
    _header_row(ws, r, ["Parameter", "Hasil", "Satuan", "Indeks TIPHON", "Kategori", "Keterangan singkat"]); r += 1
    tp, lo, de, ji = m["throughput"], m["loss"], m["delay"], m["jitter"]

    tp_ket = (f"≈ {fmt_id(tp['kbps'],2)} Kbps; {fmt_id(tp['pct'],3)}% dari kapasitas link "
              f"{tp.get('capacity_human') or fmt_id(tp['capacity_bps'],0) + ' bps'}"
              if tp["pct"] is not None else
              ("≈ " + fmt_id(tp["kbps"], 2) + " Kbps — persentase menunggu kapasitas link: "
               + konfigurasi_proyek.PESAN_BANDWIDTH_BELUM_ADA
               if tp["kbps"] is not None else "Tidak dapat dihitung"))
    rows_param = [
        ("Throughput — " + (mq.get("mode_label") or "MQTT — Semua Paket MQTT (Default)"),
         tp["bps"], "bps", tp["index"], tp["category"], tp_ket),
        ("Throughput (%)", tp["pct"], "% dari kapasitas link", tp["index"], tp["category"],
         (f"Kapasitas link: {tp.get('capacity_human') or ''} "
          f"({fmt_id(tp['capacity_bps'],0)} bps) — {tp.get('bandwidth_source') or ''}"
          if tp["capacity_bps"] else
          "Kapasitas link belum tersedia — " + konfigurasi_proyek.PESAN_BANDWIDTH_BELUM_ADA)),
        ("Packet Loss", lo["pct"], "%", lo["index"], lo["category"],
         ("Dihitung dari data pengirim vs penerima (rumus laporan)" if lo["mode"] == "manual"
          else "Indikator kehilangan paket dari capture (estimasi, bukan end-to-end)")),
        ("Delay rata-rata", de["avg_ms"], "ms", de["index"], de["category"],
         f"Inter-arrival time ({de['n']:,} data)"),
        ("Jitter rata-rata", ji["avg_ms"], "ms", ji["index"], ji["category"],
         f"Nilai mutlak selisih delay ({ji['n']:,} data)"),
    ]
    if m["overall_index"] is not None:
        rows_param.append(("Indeks gabungan (info tambahan)", m["overall_index"], "rata-rata indeks 4 parameter", None, None,
                           "Bukan bagian matriks laporan"))
    for name, val, unit, idx, cat, ket in rows_param:
        ws.cell(r, 1, name)
        v = ws.cell(r, 2, val if val is not None else "—")
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            v.number_format = ("#,##0.000" if unit == "bps" else "0.0000" if unit in ("ms", "%") else "0.00")
        ws.cell(r, 3, unit)
        ws.cell(r, 4, idx if idx is not None else "—")
        ws.cell(r, 5, cat or "—")
        ws.cell(r, 6, ket)
        for col in range(1, NC + 1):
            c = ws.cell(r, col); c.border = BORDER_ALL
            c.alignment = AL_RIGHT if col == 2 else (AL_CENTER if col in (4, 5) else AL_LEFT)
        ws.cell(r, 1).font = F_LABEL
        if cat:
            fill, fg = _cat_fill(cat)
            cc = ws.cell(r, 5); cc.fill = fill; cc.font = Font(bold=True, color=fg, size=10.5)
            ws.cell(r, 4).fill = fill
            ws.cell(r, 4).font = Font(bold=True, color=fg, size=10.5)
        r += 1
    r += 1

    _subhead(ws, r, "KESIMPULAN ANALISIS (OTOMATIS)", NC); r += 1
    for s in m["conclusion"]:
        _note_row(ws, r, "• " + s, NC); r += 1
    r += 1

    _subhead(ws, r, "REFERENSI PENILAIAN", NC); r += 1
    _note_row(ws, r, "• Throughput: " + REFERENSI_THROUGHPUT + " PDF jurnal tersimpan di folder "
                     "static/referensi/ dan dapat dibaca melalui halaman Referensi di aplikasi.", NC); r += 1
    _note_row(ws, r, "• Packet Loss / Delay / Jitter: matriks TIPHON sesuai Laporan Progres QoS "
                     "kelompok MINT (senada dengan Tabel 2, 3 & 4 jurnal Saskara et al., 2024 — "
                     "delay hlm. 54, jitter hlm. 54, packet loss hlm. 55); nilai matriks "
                     "dipertahankan apa adanya.", NC); r += 1

    _subhead(ws, r, "CATATAN METODOLOGI", NC); r += 1
    for key in ("throughput", "loss", "delay", "jitter"):
        _note_row(ws, r, f"• {key.upper()}: {m[key]['note']}", NC); r += 1
    if m["warnings"]:
        r += 1
        _subhead(ws, r, "PERINGATAN PARSER / DATA", NC); r += 1
        for w in m["warnings"][:12]:
            _note_row(ws, r, "• " + w, NC); r += 1

    _autofit(ws, {1: 30, 2: 24, 3: 22, 4: 14, 5: 22, 6: 52}, NC)
    ws.freeze_panes = "A2"


# ---------------------------------------------------------------------------
# 2. THROUGHPUT
# ---------------------------------------------------------------------------
def _sheet_throughput(wb, m, raw_first, raw_last, raw_cap, n_total, filename=""):
    ws = wb.create_sheet("THROUGHPUT")
    NC = 3
    tp = m["throughput"]
    mq = m.get("mqtt") or {}
    mode = tp.get("mode") or mq.get("mode") or "mqtt"
    nama = "Semua Paket" if mode == "all" else "Paket MQTT"
    mode_label = (tp.get("mode_label") or mq.get("mode_label")
                  or TP_MODE_LABELS.get(mode, "MQTT — Semua Paket MQTT (Default)"))
    _title_bar(ws, f"THROUGHPUT {'— SEMUA PAKET' if mode == 'all' else 'MQTT'} — "
                   f"(Total Byte {nama} × 8) / Durasi Pengamatan", NC)

    # V16: RAW DATA = No, Time, Source, Destination, Protocol, Length (F),
    # MQTT (G), Delay (H), Jitter (I), Info — formula merujuk kolom yang benar.
    rng_len = f"'RAW DATA'!F{raw_first}:F{raw_last}"
    rng_mqtt = f"'RAW DATA'!G{raw_first}:G{raw_last}"
    raw_penuh = raw_cap >= n_total

    r = 3
    _subhead(ws, r, f"RUMUS ({identitas_proyek.LABEL_VERSI} — SUMBER DATA TERPILIH: {mode_label})", NC); r += 1
    r = _kv(ws, r, "Sumber data throughput", mode_label,
            "2 opsi sejak V15 — 'MQTT — Semua Paket MQTT (Default)' dan 'Tanpa Filter "
            "Paket Data — Semua Paket'. Pilihan HANYA memengaruhi Throughput; Packet "
            "Loss, Delay, dan Jitter tetap dihitung atas seluruh trafik file.")
    r = _kv(ws, r, "Rumus matematis", rumus_throughput(mode))
    r = _kv(ws, r, "Keterangan variabel",
            f"Total Byte {nama} = jumlah UKURAN FRAME "
            + ("seluruh paket yang tertangkap dalam file (tanpa filter protokol), "
               "konsisten statistik Wireshark" if mode == "all" else
               "seluruh paket MQTT yang terdeteksi (bukan hanya PUBLISH), konsisten "
               "statistik Wireshark")
            + "; 8 = konversi byte ke bit; Durasi Pengamatan = waktu paket pertama "
              "s.d. paket terakhir pada sumber data throughput (detik).")
    if raw_penuh:
        if mode == "all":
            f_bytes = f"=SUM({rng_len})"
            f_count = f"=COUNT({rng_len})"
            rumus_txt = (f"Rumus: (SUM({rng_len}) × 8) / Durasi Pengamatan — sel "
                         "berwarna di bawah memakai rumus asli")
        else:
            f_bytes = f'=SUMIF({rng_mqtt},"MQTT",{rng_len})'
            f_count = f'=COUNTIF({rng_mqtt},"MQTT")'
            rumus_txt = (f"Rumus: (SUMIF({rng_mqtt},\"MQTT\",{rng_len}) × 8) / "
                         "Durasi Pengamatan — sel berwarna di bawah memakai rumus asli")
    else:
        f_bytes = tp.get("mqtt_bytes") or 0
        f_count = tp.get("mqtt_packets") or 0
        rumus_txt = ("Rumus: (Total Byte × 8) / Durasi Pengamatan — sheet RAW DATA pada "
                     f"workbook ini hanya menampilkan {raw_cap:,} dari {n_total:,} baris, "
                     "sehingga Total Byte dan jumlah paket memakai nilai analisis penuh "
                     "(bukan SUM sheet) agar angka tidak menyimpang")
    r = _kv(ws, r, "Rumus Excel (dipakai di sheet ini)", rumus_txt)
    r += 1

    _subhead(ws, r, "DATA YANG DIGUNAKAN (SEL HIDUP — RUMUS EXCEL ASLI)", NC); r += 1
    row_bytes = r
    if raw_penuh:
        r = _kv(ws, r, f"Total Byte {nama} (formula kolom RAW DATA)", f_bytes,
                f"{tp.get('mqtt_bytes') or 0:,} byte menurut analisis aplikasi — formula "
                "menghitung langsung dari sheet RAW DATA", num_fmt="#,##0")
    else:
        r = _kv(ws, r, f"Total Byte {nama}", f_bytes,
                f"{tp.get('mqtt_bytes') or 0:,} byte (nilai analisis penuh)", num_fmt="#,##0")
    row_factor = r
    r = _kv(ws, r, "Faktor konversi byte → bit", 8, "1 byte = 8 bit", num_fmt="0")
    row_dur = r
    r = _kv(ws, r, "Durasi pengamatan (detik)", tp.get("mqtt_duration_s") if tp.get("mqtt_duration_s") is not None else 0,
            "paket pertama s.d. terakhir pada sumber data throughput", num_fmt="0.000000")
    row_jumlah = r
    if raw_penuh:
        r = _kv(ws, r, f"Jumlah paket {nama} (formula kolom RAW DATA)", f_count,
                f"{tp.get('mqtt_packets') or 0:,} paket menurut analisis aplikasi", num_fmt="#,##0")
    else:
        r = _kv(ws, r, f"Jumlah paket {nama}", f_count,
                f"{tp.get('mqtt_packets') or 0:,} paket menurut analisis aplikasi", num_fmt="#,##0")
    r += 1

    _subhead(ws, r, "TAHAPAN PERHITUNGAN", NC); r += 1
    row_bits = r
    r = _kv(ws, r, f"Tahap 1 — Total Byte {nama} × 8", f"=B{row_bytes}*B{row_factor}",
            f"hasil: {(tp.get('mqtt_bytes') or 0) * 8:,} bit", num_fmt="#,##0")
    row_bps = r
    r = _kv(ws, r, "Tahap 2 — (Hasil Tahap 1) ÷ Durasi pengamatan", f"=B{row_bits}/B{row_dur}",
            f"hasil: {fmt_id(tp['bps'],3)} bps" if tp["bps"] is not None else "—", num_fmt="#,##0.000")
    r = _kv(ws, r, "Hasil — Throughput (bps)", f"=B{row_bps}",
            "hasil akhir sesuai rumus — identik dengan Dashboard Hasil", num_fmt="#,##0.000")
    r = _kv(ws, r, "Hasil dalam Kbps", f"=B{row_bps}/1000", "", num_fmt="#,##0.000")
    r = _kv(ws, r, "Hasil dalam Mbps", f"=B{row_bps}/1000000", "", num_fmt="#,##0.000000")
    r += 1

    _subhead(ws, r, "PERSENTASE THROUGHPUT — PERSAMAAN 2 (SASKARA et al., 2024)", NC); r += 1
    row_cap = r
    if tp["capacity_bps"]:
        r = _kv(ws, r, "Kapasitas link (bps)", tp["capacity_bps"],
                (f"{tp.get('capacity_human') or ''} — sumber: "
                 f"{tp.get('bandwidth_source') or 'tersimpan'}; dipakai pada analisis ini "
                 "(tersimpan bersama hasil, tidak berubah bila konfigurasi diperbarui)"),
                num_fmt="#,##0")
        row_pct = r
        r = _kv(ws, r, "Throughput (%) — Persamaan 2", f"=B{row_bps}/B{row_cap}*100",
                f"Persentase Throughput = (Throughput / Alokasi Bandwidth User) × 100% = "
                f"({fmt_id(tp['bps'],3)} / {fmt_id(tp['capacity_bps'],0)}) × 100% = {fmt_id(tp['pct'],3)}%",
                num_fmt="0.000")
    else:
        r = _kv(ws, r, "Kapasitas link (bps)", "Belum tersedia",
                "Kapasitas link belum tersedia pada analisis ini. "
                + konfigurasi_proyek.PESAN_BANDWIDTH_BELUM_ADA
                + " Aplikasi tidak mengarang nilai ini.")
        r = _kv(ws, r, "Throughput (%)", "—",
                "Persentase belum dapat ditentukan: nilai bps tidak boleh langsung "
                "dibandingkan dengan persentase Tabel 1 jurnal")
    r += 1

    _subhead(ws, r, "KATEGORI THROUGHPUT — TABEL 1 JURNAL SASKARA et al. (2024)", NC); r += 1
    fill, fg = _cat_fill(tp["category"])
    a = ws.cell(r, 1, "Kategori throughput"); a.font = F_LABEL; a.border = BORDER_ALL
    b = ws.cell(r, 2, tp["category"] or "Belum dapat ditentukan")
    b.fill = fill; b.font = Font(bold=True, color=fg, size=10.5); b.border = BORDER_ALL; b.alignment = AL_CENTER
    c = ws.cell(r, 3, f"Indeks {tp['index']}" if tp["index"]
                else ("kategori: " + STATUS_TANPA_DASAR if tp["pct"] is not None
                      else "menunggu kapasitas link — " + konfigurasi_proyek.PESAN_BANDWIDTH_BELUM_ADA))
    c.font = F_BODY; c.border = BORDER_ALL
    r += 1
    r = _kv(ws, r, "Alasan klasifikasi", tp["reason"] or "-")
    r = _kv(ws, r, "Referensi penilaian throughput", REFERENSI_THROUGHPUT,
            "PDF jurnal tersimpan lokal: static/referensi/ (bisa dibaca di halaman Referensi aplikasi)")
    r = _kv(ws, r, "Halaman referensi yang digunakan", tp.get("reference_pages",
            REFERENSI_HALAMAN_THROUGHPUT), "")
    _note_row(ws, r, "Catatan: " + tp["note"], NC); r += 1

    # ---- BARU V14: Contoh Perhitungan Throughput MQTT (di bawah tabel hasil) ----
    try:
        from . import manual_calc as _mc
        _ct = _mc.contoh_throughput_block(m, filename)
    except Exception:
        _ct = None
    if _ct:
        r += 1
        _subhead(ws, r, _ct["judul"].upper(), NC); r += 1
        for line in _ct["lines"]:
            c = ws.cell(r, 1, line)
            c.font = F_BODY
            ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=NC)
            c.alignment = AL_LEFT
            r += 1

    _autofit(ws, {1: 42, 2: 34, 3: 52}, NC)
    ws.freeze_panes = "A2"
    return ws


# ---------------------------------------------------------------------------
# 3. PACKET LOSS
# ---------------------------------------------------------------------------
def _sheet_loss(wb, m):
    ws = wb.create_sheet("PACKET LOSS")
    NC = 3
    _title_bar(ws, "PACKET LOSS — ((Dikirim − Diterima) / Dikirim) × 100%", NC)
    lo = m["loss"]

    r = 3
    _subhead(ws, r, "RUMUS", NC); r += 1
    r = _kv(ws, r, "Rumus matematis",
            "Packet Loss (%) = ((Jumlah Paket Dikirim − Jumlah Paket Diterima) / Jumlah Paket Dikirim) × 100%")
    r = _kv(ws, r, "Keterangan variabel",
            "Jumlah Paket Dikirim = total paket yang dikirim; Jumlah Paket Diterima = total paket yang diterima.")
    r += 1

    if lo["mode"] == "manual":
        _subhead(ws, r, "DATA YANG DIGUNAKAN — PACKET LOSS PENGIRIM–PENERIMA (RUMUS LAPORAN)", NC); r += 1
        row_sent = r
        r = _kv(ws, r, "Jumlah Paket Dikirim", lo["sent"], "dari input manual pengguna", num_fmt="#,##0")
        row_recv = r
        r = _kv(ws, r, "Jumlah Paket Diterima", lo["received"], "dari input manual pengguna", num_fmt="#,##0")
        row_lost = r
        r = _kv(ws, r, "Jumlah Paket Hilang", f"=B{row_sent}-B{row_recv}",
                f"= {lo['lost']:,} paket", num_fmt="#,##0")
        r += 1
        _subhead(ws, r, "TAHAPAN PERHITUNGAN", NC); r += 1
        r = _kv(ws, r, "Tahap 1 — Dikirim − Diterima", f"=B{row_sent}-B{row_recv}",
                f"{lo['sent']:,} − {lo['received']:,} = {lo['lost']:,}", num_fmt="#,##0")
        if lo["pct"] is not None:
            r = _kv(ws, r, "Tahap 2 — (Hilang / Dikirim) × 100%", f"=B{row_lost}/B{row_sent}*100",
                    f"({lo['lost']:,} / {lo['sent']:,}) × 100% = {fmt_id(lo['pct'],4)}%", num_fmt="0.0000")
            r = _kv(ws, r, "Hasil — Packet Loss", f"=B{row_lost}/B{row_sent}*100", "persen", num_fmt="0.0000")
        else:
            r = _kv(ws, r, "Hasil — Packet Loss", "Tidak dihitung",
                    "Data tidak konsisten (diterima > dikirim); aplikasi tidak membuat angka palsu")
        fill, fg = _cat_fill(lo["category"])
        a = ws.cell(r, 1, "Kategori packet loss"); a.font = F_LABEL; a.border = BORDER_ALL
        b = ws.cell(r, 2, lo["category"] or "—"); b.fill = fill; b.font = Font(bold=True, color=fg, size=10.5)
        b.border = BORDER_ALL; b.alignment = AL_CENTER
        c = ws.cell(r, 3, f"Indeks {lo['index']}" if lo["index"] else "-"); c.font = F_BODY; c.border = BORDER_ALL
        r += 1
        r = _kv(ws, r, "Alasan klasifikasi", lo["reason"] or "-")
        r += 1
        _note_row(ws, r, "Catatan: " + lo["note"], NC); r += 1
    else:
        _subhead(ws, r, f"MODE — INDIKATOR KEHILANGAN PAKET DARI CAPTURE ({lo['mode'].upper()}) — ESTIMASI, BUKAN END-TO-END", NC); r += 1
        r = _kv(ws, r, "Sifat angka di bawah ini",
                "Indikator kehilangan paket dari SATU titik capture Wireshark — BUKAN packet loss "
                "pengirim–penerima sesuai rumus laporan, sehingga tidak boleh dilaporkan sebagai "
                "packet loss end-to-end (juga tidak boleh diklaim 0% hanya karena indikator kosong)")
        r = _kv(ws, r, "Total paket tertangkap", m["packets"], "", num_fmt="#,##0")
        row_lost = r
        r = _kv(ws, r, "Indikator 'lost segment' pada teks Info", lo["lost_indicators"],
                "dihitung dari pola: lost segment / previous segment not captured / acked unseen segment", num_fmt="#,##0")
        r = _kv(ws, r, "Retransmission (terpisah, bukan jumlah paket hilang)", lo["retransmissions"], "", num_fmt="#,##0")
        r = _kv(ws, r, "Duplicate ACK (terpisah, informasi)", lo["duplicate_acks"], "", num_fmt="#,##0")
        r += 1
        _subhead(ws, r, "TAHAPAN PERHITUNGAN (ESTIMASI)", NC); r += 1
        if lo["pct"] is not None:
            r = _kv(ws, r, "Tahap 1 — indikator lost segment", lo["lost_indicators"], "paket", num_fmt="#,##0")
            row_total = row_lost - 1  # total paket
            r = _kv(ws, r, "Tahap 2 — (Indikator / Total paket) × 100%",
                    f"=B{row_lost}/B{row_total}*100",
                    f"({lo['lost_indicators']:,} / {m['packets']:,}) × 100% = {fmt_id(lo['pct'],4)}%",
                    num_fmt="0.0000")
            r = _kv(ws, r, "Hasil — Packet Loss (estimasi)", f"=B{row_lost}/B{row_total}*100", "persen", num_fmt="0.0000")
        else:
            r = _kv(ws, r, "Hasil — Packet Loss", "Tidak dapat diukur",
                    "Tidak ada indikator pada file; gunakan input manual dikirim/diterima")
        fill, fg = _cat_fill(lo["category"])
        a = ws.cell(r, 1, "Kategori packet loss"); a.font = F_LABEL; a.border = BORDER_ALL
        b = ws.cell(r, 2, lo["category"] or "—"); b.fill = fill; b.font = Font(bold=True, color=fg, size=10.5)
        b.border = BORDER_ALL; b.alignment = AL_CENTER
        c = ws.cell(r, 3, f"Indeks {lo['index']}" if lo["index"] else "-"); c.font = F_BODY; c.border = BORDER_ALL
        r += 1
        r = _kv(ws, r, "Alasan klasifikasi", lo["reason"] or "-")
        r += 1
        _note_row(ws, r, "Catatan keterbatasan: " + lo["note"], NC); r += 1

    _autofit(ws, {1: 44, 2: 30, 3: 58}, NC)
    ws.freeze_panes = "A2"


# ---------------------------------------------------------------------------
# 4-5. DELAY & JITTER — tabel 11 kolom format referensi 1552.csv (V16)
# ---------------------------------------------------------------------------
# Susunan kolom PERSIS file referensi 1552.csv — kolom kosong dipertahankan
# sebagai pemisah agar tata letak sama dengan perhitungan manual:
#   No | Time | (kosong) | (kosong) | time 2 | time 1 | delay | (kosong)
#   | delay 1 | delay 2 | jitter
HEADER_DJ_REF = ["No", "Time", "", "", "time 2", "time 1", "delay", "",
                 "delay 1", "delay 2", "jitter"]
WIDTH_DJ_REF = {1: 8, 2: 14, 3: 3, 4: 3, 5: 14, 6: 14, 7: 13, 8: 3,
                9: 13, 10: 13, 11: 13}
FMT_DJ = "#,##0.#########"   # tampilan ringkasan: tanpa nol pembelakang


def _dj_style_row(ws, r, i):
    """Border + garis selang-seling lembut untuk satu baris tabel 11 kolom."""
    for col in range(1, 12):
        c = ws.cell(r, col)
        c.border = BORDER_ALL
        c.alignment = AL_CENTER if col in (1, 3, 4, 8) else AL_RIGHT
        if i % 2 == 1:
            c.fill = PatternFill("solid", fgColor=C_ALT_BG)


def _dj_rows_common(ws, data_start, timed_rows):
    """Tulis kolom umum tabel 11 kolom + formula Delay aktif per baris.

    Baris ke-i (0-based) ditulis pada Excel row = data_start + i:
      A No · B Time · C,D kosong · E time 2 · F time 1 · G delay · H kosong.
    Formula aktif kolom delay (bukan nilai statis):
      G{r} = (E{r} − F{r}) × 1000   — ada bila ada paket berikutnya;
      baris terakhir E/F/G dibiarkan kosong (konvensi file referensi,
      tanpa angka 0 palsu). Kolom I/J/K diisi pemanggil (beda antar sheet).
    Return jumlah baris data yang ditulis.
    """
    n = min(len(timed_rows), MAX_SHEET_ROWS)
    for i in range(n):
        r = data_start + i
        row = timed_rows[i]
        ws.cell(r, 1, row["no"]).number_format = "0"
        ws.cell(r, 2, row["time_s"]).number_format = "General"
        if i + 1 < n:                       # ada paket berikutnya → time 2/time 1/delay
            ws.cell(r, 5, timed_rows[i + 1]["time_s"]).number_format = "General"
            ws.cell(r, 6, row["time_s"]).number_format = "General"
            ws.cell(r, 7, f"=(E{r}-F{r})*1000").number_format = "General"
        _dj_style_row(ws, r, i)
    return n


def _dj_rekap_cell(ws, r, col, label, value, num_fmt=FMT_DJ):
    """Pasangan label|nilai ringkasan (kolom E/F dan I/J — posisi persis
    file referensi 1552.csv). Nilai formula dibiarkan aktif."""
    lc = ws.cell(r, col, label)
    lc.font = F_LABEL
    lc.border = BORDER_ALL
    lc.alignment = AL_LEFT
    vc = ws.cell(r, col + 1, value)
    vc.font = F_BODY
    vc.border = BORDER_ALL
    vc.alignment = AL_RIGHT
    if isinstance(value, str) and value.startswith("="):
        vc.number_format = num_fmt


def _dj_rekap(ws, r, data_start, data_end, n, side_delay_note, side_jitter_note,
              param_key, m):
    """Blok ringkasan Total/Rata-rata/Jumlah Sampel di bawah tabel — SEMUA
    formula Excel aktif (SUM/AVERAGE/COUNT) yang merujuk ke seluruh sel data
    pada sheet ini. Rentang menyesuaikan jumlah baris data file."""
    _subhead(ws, r, "TOTAL & RATA-RATA — FORMULA SUM/AVERAGE AKTIF "
                    "(POSISI KOLOM PERSIS FILE REFERENSI 1552.csv)", NC := 11); r += 1
    if n >= 2:
        _dj_rekap_cell(ws, r, 5, "Total Delay", f"=SUM(G{data_start}:G{data_end})")
        if n >= 3:
            _dj_rekap_cell(ws, r, 9, "Total Jitter", f"=SUM(K{data_start}:K{data_end})")
        else:
            _dj_rekap_cell(ws, r, 9, "Total Jitter", "Butuh ≥ 3 paket bertimestamp")
        r += 1
        _dj_rekap_cell(ws, r, 5, "Rata-rata Delay", f"=AVERAGE(G{data_start}:G{data_end})")
        if n >= 3:
            _dj_rekap_cell(ws, r, 9, "Rata-rata Jitter", f"=AVERAGE(K{data_start}:K{data_end})")
        else:
            _dj_rekap_cell(ws, r, 9, "Rata-rata Jitter", "—")
        r += 1
        _dj_rekap_cell(ws, r, 5, "Jumlah Sampel Delay",
                       f"=COUNT(G{data_start}:G{data_end})")
        if n >= 3:
            _dj_rekap_cell(ws, r, 9, "Jumlah Sampel Jitter",
                           f"=COUNT(K{data_start}:K{data_end})")
        else:
            _dj_rekap_cell(ws, r, 9, "Jumlah Sampel Jitter", 0)
        r += 1
        _note_row(ws, r,
                  f"Rentang formula menyesuaikan jumlah baris data file ini "
                  f"(G{data_start}:G{data_end} dan K{data_start}:K{data_end}). "
                  "SUM/AVERAGE/COUNT Excel otomatis melewatkan sel kosong — JANGAN "
                  "dibagi dengan jumlah baris: jumlah sampel Delay = pasangan timestamp "
                  "valid (baris terakhir tidak punya pasangan) dan jumlah sampel Jitter "
                  "= pasangan Delay valid yang berurutan; keduanya TIDAK selalu sama "
                  "(aturan file referensi 1552.csv). Header dan kolom kosong tidak ikut "
                  "dihitung. " + side_delay_note + " " + side_jitter_note, 11); r += 1
    else:
        _note_row(ws, r, "Ringkasan tidak dapat dihitung — minimal 2 paket "
                         "bertimestamp diperlukan agar ada satu pasangan timestamp.", 11); r += 1

    fill, fg = _cat_fill(m[param_key]["category"])
    a = ws.cell(r, 1, f"Kategori TIPHON {param_key}"); a.font = F_LABEL; a.border = BORDER_ALL
    b = ws.cell(r, 2, m[param_key]["category"] or "—"); b.fill = fill
    b.font = Font(bold=True, color=fg, size=10.5); b.border = BORDER_ALL; b.alignment = AL_CENTER
    c = ws.cell(r, 3, f"Indeks {m[param_key]['index']}" if m[param_key]["index"] else "-")
    c.font = F_BODY; c.border = BORDER_ALL
    r += 1
    r = _kv(ws, r, "Alasan klasifikasi", m[param_key]["reason"] or "-")
    _note_row(ws, r, "Catatan: " + m[param_key]["note"], 11); r += 1
    return r


def _sheet_delay(wb, rows, m):
    """V16 — sheet DELAY (TERPISAH dari sheet JITTER): tabel 11 kolom persis
    file referensi 1552.csv dengan FORMULA Excel aktif di setiap sel
    perhitungan:
      delay   : =(E{r}-F{r})*1000
      delay 1 : =G{r}-G{r+1}   → Delay_N − Delay_(N+1)  (kolom referensi)
      delay 2 : =G{r+1}        → Delay_(N+1)            (kolom referensi)
      jitter  : =ABS(G{r}-G{r-1}) → |Delay_N − Delay_(N−1)|
    Ringkasan Total/Rata-rata di bawah tabel memakai SUM/AVERAGE/COUNT aktif.
    """
    ws = wb.create_sheet("DELAY")
    _title_bar(ws, "DELAY — Delay = (Time 2 − Time 1) × 1000 (format referensi 1552.csv)", 11)

    r = 3
    _subhead(ws, r, "RUMUS & KETERANGAN — METODE FILE REFERENSI 1552.csv", 11); r += 1
    r = _kv(ws, r, "Rumus matematis", "Delay (ms) = (Time 2 − Time 1) × 1000")
    r = _kv(ws, r, "Keterangan variabel",
            "Time 2 = timestamp paket berikutnya (kolom \"time 2\"); Time 1 = timestamp "
            "paket pada baris ini (kolom \"time 1\", sama dengan kolom Time); faktor 1000 "
            "mengonversi detik → milidetik. Baris pertama memiliki delay (paket #1 → #2); "
            "baris terakhir tidak memiliki paket berikutnya sehingga kolom time 2/time 1/"
            "delay/delay 1/delay 2/jitter-nya kosong — tidak ada angka 0 palsu "
            "(konvensi file referensi).")
    r = _kv(ws, r, "Formula Excel aktif di tabel",
            "delay: =(E{baris}−F{baris})*1000 · delay 1: =G{baris}−G{baris+1} · "
            "delay 2: =G{baris+1} · jitter: =ABS(G{baris}−G{baris−1}). Klik sel mana pun "
            "pada kolom delay/delay 1/delay 2/jitter — formula terlihat di formula bar "
            "Microsoft Excel dan ikut berubah bila nilai sumber diubah.")
    r = _kv(ws, r, "Satuan",
            "Kolom Time/time 2/time 1 dalam detik (sesuai file referensi); kolom "
            "delay/delay 1/delay 2/jitter dalam milidetik (ms).")
    r += 1

    _header_row(ws, r, HEADER_DJ_REF); r += 1
    data_start = r
    timed_rows = [x for x in rows if x["time_s"] is not None]
    n = _dj_rows_common(ws, data_start, timed_rows)
    # delay 1 & delay 2 (semantik kolom file referensi: selisih dengan delay
    # BERIKUTNYA) — hanya bila delay berikutnya tersedia agar tidak muncul
    # artifact "sel kosong = 0" Excel pada baris kedua dari akhir.
    for i in range(max(0, n - 2)):
        r2 = data_start + i
        ws.cell(r2, 9, f"=G{r2}-G{r2+1}").number_format = "General"
        ws.cell(r2, 10, f"=G{r2+1}").number_format = "General"
    # kolom jitter — |Delay_N − Delay_(N−1)|; baris pertama kosong (belum ada
    # Delay sebelumnya), baris terakhir kosong (tidak punya delay sendiri)
    for i in range(1, max(0, n - 1)):
        r2 = data_start + i
        ws.cell(r2, 11, f"=ABS(G{r2}-G{r2-1})").number_format = "General"
    data_end = data_start + n - 1
    r = data_end + 1

    if len(timed_rows) > MAX_SHEET_ROWS:
        _note_row(ws, r, f"… tabel menampilkan {MAX_SHEET_ROWS:,} baris pertama dari "
                         f"{len(timed_rows):,} paket bertimestamp. Data lengkap tersedia "
                         "melalui Download CSV Data Mentah; formula ringkasan di bawah "
                         "mencakup baris yang ditampilkan pada sheet ini.", 11)
        r += 1
    r += 1

    r = _dj_rekap(ws, r, data_start, data_end, n,
                  "Sheet ini adalah sheet DELAY — sheet JITTER tersedia terpisah "
                  "dengan formula ABS(Delay 2 − Delay 1) yang mengacu ke sel kolom "
                  "delay-nya sendiri.",
                  "", "delay", m)
    _autofit(ws, WIDTH_DJ_REF, 11)
    ws.freeze_panes = f"A{data_start}"
    return ws


# ---------------------------------------------------------------------------
# 5. JITTER — tabel per paket dengan rumus Excel asli
# ---------------------------------------------------------------------------
def _sheet_jitter(wb, rows, m):
    """V16 — sheet JITTER (TERPISAH dari sheet DELAY): susunan tabel sama
    dengan contoh perhitungan manual (11 kolom referensi 1552.csv) dengan
    FORMULA Excel aktif yang mengacu ke sel kolom delay pada sheet ini:
      delay   : =(E{r}-F{r})*1000                (nilai delay yang sama dgn sheet DELAY)
      delay 1 : =G{r-1}   → nilai Delay SEBELUMNYA
      delay 2 : =G{r}     → nilai Delay SAAT INI
      jitter  : =ABS(J{r}-I{r}) → ABS(Delay 2 − Delay 1)
    Baris pertama belum memiliki pasangan Delay → delay 1/delay 2/jitter
    kosong (tanpa angka palsu); jumlah sampel jitter = pasangan Delay valid
    yang berurutan (M−2 untuk M paket — berbeda dari jumlah sampel delay).
    """
    ws = wb.create_sheet("JITTER")
    _title_bar(ws, "JITTER — Jitter = ABS(Delay 2 − Delay 1) (format referensi 1552.csv)", 11)

    r = 3
    _subhead(ws, r, "RUMUS & KETERANGAN — METODE FILE REFERENSI 1552.csv", 11); r += 1
    r = _kv(ws, r, "Rumus matematis", "Jitter (ms) = ABS(Delay 2 − Delay 1)")
    r = _kv(ws, r, "Keterangan variabel",
            "Delay 2 = nilai Delay saat ini (baris ini); Delay 1 = nilai Delay sebelumnya "
            "(baris sebelumnya); ABS membuat hasil selisih selalu positif. Contoh file "
            "referensi: ABS(0,2024 − 180,1044) = 179,902 ms. Baris pertama belum memiliki "
            "pasangan Delay sehingga kolom delay 1/delay 2/jitter-nya kosong — tanpa "
            "angka palsu.")
    r = _kv(ws, r, "Formula Excel aktif di tabel",
            "delay 1: =G{baris−1} · delay 2: =G{baris} · jitter: =ABS(J{baris}−I{baris}) "
            "— formula mengacu ke sel kolom delay pada sheet ini; klik sel untuk "
            "melihatnya di formula bar Microsoft Excel.")
    r = _kv(ws, r, "Satuan",
            "Kolom Time/time 2/time 1 dalam detik (sesuai file referensi); kolom delay/"
            "delay 1/delay 2/jitter dalam milidetik (ms).")
    r += 1

    _header_row(ws, r, HEADER_DJ_REF); r += 1
    data_start = r
    timed_rows = [x for x in rows if x["time_s"] is not None]
    n = _dj_rows_common(ws, data_start, timed_rows)
    # delay 1 (Delay sebelumnya) & delay 2 (Delay saat ini) + jitter =
    # ABS(Delay 2 − Delay 1) — hanya pada baris yang punya pasangan Delay valid
    # (butuh delay baris ini DAN baris sebelumnya).
    for i in range(1, max(0, n - 1)):
        r2 = data_start + i
        ws.cell(r2, 9, f"=G{r2-1}").number_format = "General"
        ws.cell(r2, 10, f"=G{r2}").number_format = "General"
        ws.cell(r2, 11, f"=ABS(J{r2}-I{r2})").number_format = "General"
    data_end = data_start + n - 1
    r = data_end + 1

    if len(timed_rows) > MAX_SHEET_ROWS:
        _note_row(ws, r, f"… tabel menampilkan {MAX_SHEET_ROWS:,} baris pertama dari "
                         f"{len(timed_rows):,} paket bertimestamp. Data lengkap tersedia "
                         "melalui Download CSV Data Mentah; formula ringkasan di bawah "
                         "mencakup baris yang ditampilkan pada sheet ini.", 11)
        r += 1
    r += 1

    r = _dj_rekap(ws, r, data_start, data_end, n,
                  "Sheet ini adalah sheet JITTER — sheet DELAY tersedia terpisah "
                  "dengan formula delay =(Time 2 − Time 1) × 1000 pada sheet-nya "
                  "sendiri.",
                  "", "jitter", m)
    _autofit(ws, WIDTH_DJ_REF, 11)
    ws.freeze_panes = f"A{data_start}"
    return ws


# ---------------------------------------------------------------------------
# 6. MATRIKS TIPHON
# ---------------------------------------------------------------------------
def _sheet_matrix(wb, m):
    ws = wb.create_sheet("MATRIKS TIPHON")
    NC = 6
    _title_bar(ws, "MATRIKS STANDAR ACUAN QoS — TABEL 1 JURNAL + MATRIKS LAPORAN", NC)

    r = 3
    _subhead(ws, r, "TABEL 1 — KATEGORI THROUGHPUT (SASKARA et al., 2024, JATI VOL. 14 NO. 1, HLM. 53)", NC); r += 1
    _header_row(ws, r, ["Kategori", "Indeks", "Throughput (%)", "Keterangan", "", ""]); r += 1
    ket_t1 = {4: "Nilai acuan tabel (jurnal tidak menjelaskan rentang antar nilai secara eksplisit)",
              3: "Nilai acuan tabel", 2: "Nilai acuan tabel", 1: "Kondisi eksplisit tabel: <25%"}
    for row in TABEL1_THROUGHPUT_JURNAL:
        ws.cell(r, 1, row["kategori"])
        ws.cell(r, 2, row["indeks"])
        ws.cell(r, 3, row["nilai"])
        ws.cell(r, 4, ket_t1[row["indeks"]])
        fill, fg = _cat_fill(row["kategori"])
        for col in range(1, 5):
            c = ws.cell(r, col)
            c.border = BORDER_ALL
            c.alignment = AL_CENTER if col in (2, 3) else Alignment(horizontal="left", vertical="center")
            c.font = Font(bold=(col == 1), color=fg if col <= 2 else C_TEXT_DARK, size=10.5)
            if col <= 2:
                c.fill = fill
        r += 1
    _note_row(ws, r, "Sumber: " + REFERENSI_THROUGHPUT + " Aturan V5: p<25% → Jelek (eksplisit "
                     "Tabel 1); 25–50% → " + STATUS_TANPA_DASAR + " (rentang tidak dijelaskan "
                     "jurnal); 50–75% → Bagus dan >75% → Sangat bagus (mengikuti penerapan "
                     "tabel oleh penulis jurnal — Tabel 5 & 9: 73,93% → indeks 3; 84,30% → "
                     "indeks 4). " + CATATAN_RENTANG_TABEL1, NC); r += 2

    _subhead(ws, r, "MATRIKS TIPHON LAPORAN — ACUAN PACKET LOSS, DELAY, JITTER (SESUAI LAPORAN; TIDAK DIUBAH)", NC); r += 1
    _header_row(ws, r, ["Kategori", "Indeks", "Packet Loss (%)", "Delay (ms)", "Jitter (ms)",
                        "Catatan"]); r += 1
    for row in TIPHON_MATRIX:
        ws.cell(r, 1, row["kategori"])
        ws.cell(r, 2, row["indeks"])
        ws.cell(r, 3, row["loss"])
        ws.cell(r, 4, row["delay"])
        ws.cell(r, 5, row["jitter"])
        ws.cell(r, 6, "Kolom throughput matriks laporan tidak dipakai untuk klasifikasi — "
                      "digantikan Tabel 1 jurnal (di atas)")
        fill, fg = _cat_fill(row["kategori"])
        for col in range(1, NC + 1):
            c = ws.cell(r, col)
            c.border = BORDER_ALL
            c.alignment = AL_CENTER if col > 1 else Alignment(horizontal="left", vertical="center")
            c.font = Font(bold=(col == 1), color=fg if col <= 2 else C_TEXT_DARK, size=10.5)
            if col <= 2:
                c.fill = fill
        r += 1
    r += 1

    _subhead(ws, r, "HASIL PENGUJIAN FILE INI", NC); r += 1
    _header_row(ws, r, ["Parameter", "Hasil", "Satuan", "Indeks TIPHON", "Kategori",
                        "Alasan klasifikasi"]); r += 1
    tp, lo, de, ji = m["throughput"], m["loss"], m["delay"], m["jitter"]
    hasil = [
        ("Throughput (%) — Tabel 1 jurnal", tp["pct"] if tp["pct"] is not None else (tp["bps"] if tp["bps"] is not None else "—"),
         "% dari kapasitas link" if tp["pct"] is not None else ("bps aktual — kapasitas link belum tersedia" if tp["bps"] is not None else "—"),
         tp["index"], tp["category"], tp["reason"]),
        ("Packet Loss", lo["pct"] if lo["pct"] is not None else "—", "%", lo["index"], lo["category"], lo["reason"]),
        ("Delay", de["avg_ms"] if de["avg_ms"] is not None else "—", "ms", de["index"], de["category"], de["reason"]),
        ("Jitter", ji["avg_ms"] if ji["avg_ms"] is not None else "—", "ms", ji["index"], ji["category"], ji["reason"]),
    ]
    for name, val, unit, idx, cat, reason in hasil:
        ws.cell(r, 1, name).font = F_LABEL
        v = ws.cell(r, 2, val)
        if isinstance(val, float):
            v.number_format = "0.0000"
        ws.cell(r, 3, unit)
        ws.cell(r, 4, idx if idx is not None else "—")
        ws.cell(r, 5, cat or "—")
        ws.cell(r, 6, reason or "-")
        for col in range(1, NC + 1):
            c = ws.cell(r, col); c.border = BORDER_ALL
            c.alignment = AL_CENTER if col in (3, 4) else AL_LEFT
        if cat:
            fill, fg = _cat_fill(cat)
            ws.cell(r, 5).fill = fill
            ws.cell(r, 5).font = Font(bold=True, color=fg, size=10.5)
            ws.cell(r, 4).fill = fill
        r += 1
    r += 1

    _subhead(ws, r, "ATURAN BATAS YANG DITERAPKAN APLIKASI (DOKUMENTASI)", NC); r += 1
    rules = [
        "1. Throughput diklasifikasikan dengan TABEL 1 jurnal Saskara et al. (2024), hlm. 53: nilai acuan "
        "100% (4), 75% (3), 50% (2), <25% (1). Aturan V5: p<25% → Jelek (kondisi eksplisit tabel); "
        "25–50% → " + STATUS_TANPA_DASAR + " (rentang tidak dijelaskan jurnal dan tanpa contoh "
        "penerapan — kategori tidak dikarang); 50–75% → Bagus; >75% → Sangat bagus (dasar rentang: "
        "penerapan tabel oleh penulis jurnal — Tabel 5 & 9: 73,93% → indeks 3; 84,30% → indeks 4).",
        "2. Packet loss: tepat 0% → Sangat Bagus; >0–3% → Bagus; >3–15% → Sedang; >25% → Buruk "
        "(matriks laporan, dipertahankan persis).",
        "3. Rentang packet loss >15% s.d. 25% TIDAK terdefinisi pada tabel laporan — ditandai "
        "\"Di luar rentang matriks laporan\" tanpa mengarang standar baru dan tanpa mengubah tabel.",
        "4. Jitter: tepat 0 ms → Sangat Bagus; 0–75 ms → Bagus (tepat 75 masuk Bagus); 75–125 ms → Sedang "
        "(tepat 125 masuk Sedang); >125 ms → Buruk.",
        "5. Persentase throughput = (Throughput / Alokasi Bandwidth User) × 100% (Persamaan 2, hlm. 54). "
        "V5: kapasitas link diisi pada halaman Analisis QoS (prioritas) atau memakai konfigurasi default "
        "menu Konfigurasi Jaringan; nilai yang benar-benar dipakai tersimpan pada hasil analisis. Bila "
        "belum tersedia, persentase & kategori ditunda dengan pemberitahuan — bps tidak boleh dibandingkan dengan persen.",
        "6. Delay yang diukur adalah inter-arrival time dari satu sisi capture (bukan one-way latency); "
        "indikator kehilangan paket dari capture satu titik BUKAN packet loss end-to-end.",
    ]
    for t in rules:
        _note_row(ws, r, t, NC); r += 1
    r += 1
    _note_row(ws, r, "Catatan penting: matriks laporan di atas dipertahankan PERSIS seperti yang tertulis "
                     "pada Laporan Progres QoS kelompok MINT. Rentang packet loss di antara 3%, 15%, dan "
                     ">25% tidak mencakup semua nilai (>15–25% tidak terdefinisi) — aplikasi menampilkan "
                     "catatan ini dan tidak mengubah tabel.", NC)

    _autofit(ws, {1: 22, 2: 10, 3: 20, 4: 20, 5: 20, 6: 20}, NC)
    ws.freeze_panes = "A4"


# ---------------------------------------------------------------------------
# 7. RAW DATA
# ---------------------------------------------------------------------------
def _sheet_raw(wb, rows):
    ws = wb.create_sheet("RAW DATA")
    NC = 10
    _title_bar(ws, "RAW DATA — PAKET YANG BERHASIL DIBACA DARI FILE "
                   "(+ Delay/Jitter hasil analisis)", NC)
    # V16: kolom Length (F) dan MQTT (G) dirujuk formula sheet THROUGHPUT —
    # urutan kolom ini dipertahankan; Delay/Jitter disisipkan setelah MQTT.
    _header_row(ws, 2, ["No. Paket", "Time (s)", "Source", "Destination", "Protocol",
                        "Length (bytes)", "MQTT (filter)", "Delay (ms)", "Jitter (ms)",
                        "Info"])
    r = 3
    shown = rows[:MAX_SHEET_ROWS]
    data_end_row = 2
    for i, row in enumerate(shown):
        ws.cell(r, 1, row["no"]).number_format = "0"
        if row["time_s"] is not None:
            ws.cell(r, 2, row["time_s"]).number_format = "0.0000000"
        else:
            ws.cell(r, 2, "—")
        ws.cell(r, 3, row["src"])
        ws.cell(r, 4, row["dst"])
        ws.cell(r, 5, row["protocol"])
        ws.cell(r, 6, row["length"]).number_format = "#,##0"
        ws.cell(r, 7, row.get("mqtt", ""))
        # V16: nilai Delay/Jitter per paket dari hasil analisis yang SAMA dengan
        # sheet DELAY/JITTER (satu sumber angka). Sheet ini adalah dump data —
        # formula aktif berada di sheet DELAY & JITTER.
        if row.get("delay_ms") is not None:
            ws.cell(r, 8, round(row["delay_ms"], 12)).number_format = "General"
        if row.get("jitter_ms") is not None:
            ws.cell(r, 9, round(row["jitter_ms"], 12)).number_format = "General"
        info = str(row.get("info") or "")
        if len(info) > 32000:
            info = info[:32000] + "…"
        ws.cell(r, 10, info)
        for col in range(1, NC + 1):
            c = ws.cell(r, col)
            c.border = BORDER_ALL
            c.alignment = (AL_RIGHT if col in (1, 2, 6, 8, 9)
                           else (AL_CENTER if col in (5, 7) else AL_LEFT))
            if row.get("mqtt"):
                c.fill = PatternFill("solid", fgColor="FFF2CC")     # kuning muda: paket MQTT
            elif i % 2 == 1:
                c.fill = PatternFill("solid", fgColor=C_ALT_BG)
        data_end_row = r
        r += 1
    if len(rows) > MAX_SHEET_ROWS:
        _note_row(ws, r, f"… menampilkan {MAX_SHEET_ROWS:,} baris pertama dari {len(rows):,} paket. "
                         "Gunakan Download CSV Data Mentah untuk data lengkap.", NC)
        r += 1

    _autofit(ws, {1: 10, 2: 16, 3: 20, 4: 20, 5: 16, 6: 14, 7: 13, 8: 14, 9: 14, 10: 60}, NC)
    ws.auto_filter.ref = f"A2:J{data_end_row}"
    ws.freeze_panes = "A3"


# ---------------------------------------------------------------------------
# Workbook MQTT QoS Testing — hasil pengujian QoS 0 / QoS 1
# ---------------------------------------------------------------------------
def _mqtt_level_kv(ws, row, s):
    """Tulis metrik satu tingkat QoS sebagai baris label|nilai|ket. Return row."""
    from .mqtt_engine import RUMUS_MQTT
    rows = [
        ("Pesan dikirim publisher", s.get("sent"), "Dari log publisher"),
        ("Pesan unik dikirim", s.get("unique_sent"), "Identitas unik (device, seq)"),
        ("Pesan diterima subscriber", s.get("received"), "Seluruh entri penerimaan"),
        ("Pesan unik diterima", s.get("unique_received"), "Identitas unik yang diterima"),
        ("Pesan hilang", s.get("lost"), RUMUS_MQTT["lost"]),
        ("Pesan duplikat", s.get("duplicates"), RUMUS_MQTT["dup"]),
        ("Jumlah PUBACK", s.get("puback_count"), "Dari capture/log publisher — bukti penerimaan broker"),
        ("Tingkat keberhasilan (%)", s.get("success_pct"), RUMUS_MQTT["success"]),
        ("Delay antar publish (ms)", s.get("delay_publish_ms"), RUMUS_MQTT["delay_publish"]),
        ("Jitter antar publish (ms)", s.get("jitter_publish_ms"), "Rata-rata |Δdelay| antar PUBLISH"),
        ("Delay pesan pub→sub (ms)", s.get("delay_message_ms"), RUMUS_MQTT["delay_msg"]),
        ("Throughput MQTT (Kbps)", s.get("throughput_kbps"), RUMUS_MQTT["throughput"]),
        ("Paket TCP (capture)", s.get("tcp_packets"), "TIDAK sama dengan jumlah pesan MQTT"),
        ("Pesan MQTT (capture)", s.get("mqtt_packets"), "Hasil parsing pesan MQTT"),
    ]
    for label, val, ket in rows:
        fmt = None
        if isinstance(val, float):
            fmt = "0.0000"
        row = _kv(ws, row, label, val if val is not None else "—", ket, num_fmt=fmt)
    return row


def _sheet_mqtt_level(wb, name, s):
    ws = wb.create_sheet(name)
    NC = 3
    _title_bar(ws, f"PENGUJIAN MQTT {s.get('label')} — {identitas_proyek.NAMA_VERSI}", NC)
    r = 3
    r = _kv(ws, r, "Sumber data", ", ".join(s.get("basis") or []) or "Tidak ada data", "")
    r = _kv(ws, r, "Log publisher", s.get("sources", {}).get("publisher") or "—", "File log publisher")
    r = _kv(ws, r, "Log subscriber", s.get("sources", {}).get("subscriber") or "—", "File log subscriber")
    r = _kv(ws, r, "Capture", s.get("sources", {}).get("capture") or "—", "PCAP/PCAPNG/CSV paket")
    r += 1
    _subhead(ws, r, "HASIL PENGUJIAN", NC); r += 1
    r = _mqtt_level_kv(ws, r, s)
    r += 1
    if s.get("steps"):
        _subhead(ws, r, "TAHAPAN PERHITUNGAN (SUBSTITUSI ANGKA)", NC); r += 1
        for st in s["steps"]:
            r = _kv(ws, r, st["label"], st["result"], st["expr"])
    r += 1
    if s.get("missing_keys"):
        _subhead(ws, r, f"IDENTITAS PESAN HILANG ({s.get('missing_count', '?')} pesan)", NC); r += 1
        for mk in s["missing_keys"]:
            r = _kv(ws, r, f"device={mk.get('device')}", f"seq={mk.get('seq')}", "Ada di log publisher, tidak ada di log subscriber")
    if s.get("limitations"):
        r += 1
        _subhead(ws, r, "KETERBATASAN DATA (dilaporkan apa adanya)", NC); r += 1
        for lim in s["limitations"]:
            _note_row(ws, r, "• " + lim, NC); r += 1
    r += 1
    _note_row(ws, r, s.get("referensi") or REFERENSI_MQTT, NC)
    _autofit(ws, {1: 30, 2: 40, 3: 62}, NC)
    return ws


def build_mqtt_excel(mqtt_result, test_title="Pengujian MQTT QoS 0 & QoS 1"):
    """Workbook laporan pengujian MQTT: RINGKASAN, PERBANDINGAN, QOS 0,
    QOS 1, PESAN QOS 0, PESAN QOS 1."""
    from .mqtt_engine import REFERENSI_MQTT
    wb = Workbook()

    # ---- Sheet RINGKASAN ----
    ws = wb.active
    ws.title = "RINGKASAN"
    NC = 4
    _title_bar(ws, f"LAPORAN PENGUJIAN MQTT QoS 0 & QoS 1 — {identitas_proyek.NAMA_VERSI}", NC)
    r = 3
    r = _kv(ws, r, "Judul pengujian", test_title, "")
    r = _kv(ws, r, "Waktu laporan", datetime.now().strftime("%d/%m/%Y %H:%M:%S"), "")
    r = _kv(ws, r, "Pengembang", f"{identitas_proyek.PENGEMBANG} — "
            f"{identitas_proyek.NAMA_TERINTEGRASI_VERSI}", "")
    r += 1
    _subhead(ws, r, "PERBANDINGAN RINGKAS QoS 0 vs QoS 1", NC); r += 1
    _header_row(ws, r, ["Parameter", "QoS 0", "QoS 1", "Keterangan"]); r += 1
    for label, v0, v1, ket in mqtt_result["comparison"]["rows"][:8]:
        a = ws.cell(r, 1, label); a.font = F_LABEL; a.border = BORDER_ALL; a.alignment = AL_LEFT
        b = ws.cell(r, 2, v0 if v0 != "—" else None); b.font = F_BODY; b.border = BORDER_ALL; b.alignment = AL_RIGHT
        c = ws.cell(r, 3, v1 if v1 != "—" else None); c.font = F_BODY; c.border = BORDER_ALL; c.alignment = AL_RIGHT
        d = ws.cell(r, 4, ket); d.font = F_MUTED; d.border = BORDER_ALL; d.alignment = AL_LEFT
        r += 1
    r += 1
    _subhead(ws, r, "KESIMPULAN BERDASARKAN DATA AKTUAL", NC); r += 1
    for s in mqtt_result["conclusion"]:
        _note_row(ws, r, s, NC); r += 1
    if mqtt_result.get("warnings"):
        r += 1
        _subhead(ws, r, "CATATAN FILE & PARSING", NC); r += 1
        for w in mqtt_result["warnings"][:20]:
            _note_row(ws, r, "• " + w, NC); r += 1
    r += 1
    _note_row(ws, r, REFERENSI_MQTT, NC)
    _autofit(ws, {1: 34, 2: 22, 3: 22, 4: 58}, NC)

    # ---- Sheet PERBANDINGAN ----
    ws = wb.create_sheet("PERBANDINGAN")
    NC = 3
    _title_bar(ws, "TABEL PERBANDINGAN QoS 0 vs QoS 1", NC)
    r = 3
    _header_row(ws, r, ["Parameter", "QoS 0", "QoS 1"]); r += 1
    for label, v0, v1, ket in mqtt_result["comparison"]["rows"]:
        a = ws.cell(r, 1, label); a.font = F_LABEL; a.border = BORDER_ALL; a.alignment = AL_LEFT
        b = ws.cell(r, 2, v0 if v0 != "—" else None); b.font = F_BODY; b.border = BORDER_ALL; b.alignment = AL_RIGHT
        c = ws.cell(r, 3, v1 if v1 != "—" else None); c.font = F_BODY; c.border = BORDER_ALL; c.alignment = AL_RIGHT
        r += 1
    _autofit(ws, {1: 34, 2: 24, 3: 24}, NC)

    # ---- Detail per tingkat ----
    _sheet_mqtt_level(wb, "QOS 0", mqtt_result["qos0"])
    _sheet_mqtt_level(wb, "QOS 1", mqtt_result["qos1"])

    # ---- Data mentah pesan ----
    for name, s in (("PESAN QOS 0", mqtt_result["qos0"]), ("PESAN QOS 1", mqtt_result["qos1"])):
        ws = wb.create_sheet(name)
        msgs = s.get("raw_messages") or []
        NC = 8
        _title_bar(ws, f"DATA MENTAH PESAN — {s.get('label')}", NC)
        hdr = ["No", "Waktu (epoch s)", "Sumber", "Device", "Seq", "Jenis", "QoS", "Packet ID"]
        _header_row(ws, 3, hdr)
        rr = 4
        for i, m in enumerate(msgs[:MAX_SHEET_ROWS], 1):
            vals = [i, m.get("waktu"), m.get("sumber"), m.get("device"), m.get("seq"),
                    m.get("jenis"), m.get("qos"), m.get("packet_id")]
            for ci, v in enumerate(vals, 1):
                c = ws.cell(rr, ci, v if v is not None else ("—" if ci != 2 else None))
                c.font = F_BODY
                c.border = BORDER_ALL
                if ci in (2, 5, 7, 8):
                    c.alignment = AL_RIGHT
            rr += 1
        ws.freeze_panes = "A4"
        ws.auto_filter.ref = f"A3:H{max(rr - 1, 3)}"
        _autofit(ws, {1: 7, 2: 18, 3: 15, 4: 12, 5: 8, 6: 11, 7: 7, 8: 11}, NC)
        if not msgs:
            _note_row(ws, rr + 1, "Tidak ada data pesan — sumber untuk tingkat ini belum diunggah.", NC)

    wb.active = 0
    bio = io.BytesIO()
    wb.save(bio)
    bio.seek(0)
    return bio
