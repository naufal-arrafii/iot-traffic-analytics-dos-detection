# -*- coding: utf-8 -*-
"""
pdf_report.py — Generator Laporan PDF resmi (V11)
=================================================
REVISI V11: fitur Monitoring QoS Realtime dihapus dari modul QoS Analyzer,
sehingga generator ini kini membuat SATU jenis laporan:

  1. build_laporan_analisis(...)  — LAPORAN HASIL ANALISIS QUALITY OF
     SERVICE (QoS), dibuat HANYA dari hasil analisis file PCAP/PCAPNG/CSV
     yang benar-benar diproses (angka identik dengan dashboard).
     Isi laporan KHUSUS membahas EMPAT parameter QoS TIPHON (throughput,
     packet loss, delay, jitter). Pengujian MQTT QoS 0/1 TIDAK dimasukkan
     ke dalam laporan ini (fiturnya tetap ada di aplikasi).

  Riwayat: sebelumnya ada juga build_laporan_monitoring(...) untuk laporan
  hasil Monitoring QoS Realtime — fungsi tersebut dihapus bersama fitur
  realtime pada revisi V11 ini.

FORMAT V11 (mengikuti format formal dokumen resmi PNJ — file "contoh surat"
yang diberikan pengguna; ISI surat undangan TIDAK disalin):
  * Kop surat resmi: logo PNJ di kiri (file resmi static/logo_pnj.png dari
    pengguna), teks "KEMENTERIAN PENDIDIKAN TINGGI, SAINS, DAN TEKNOLOGI /
    POLITEKNIK NEGERI JAKARTA" di tengah, baris alamat resmi di bawahnya,
    ditutup garis tebal — persis tata letak kop dokumen resmi PNJ.
  * Font: keluarga Times (Times-Roman/Times-Bold/Times-Italic) sebagai
    pengganti setia "Times New Roman" pada PDF; angka teknis memakai
    Courier agar rata kolom.
  * Tanggal laporan diletakkan di kanan atas di bawah kop (seperti posisi
    tanggal pada dokumen resmi), dibuat OTOMATIS saat laporan diunduh.
  * Identitas penyusun (Nama, NIM, Program Studi, Jurusan, Kelas,
    Kelompok, Institusi) tampil ringkas setelah judul — tidak memenuhi
    halaman.
  * Paragraf isi rata kiri-kanan (justified), spasi/leading nyaman, tabel
    bergaris rapi dengan header abu-abu, nomor halaman pada halaman
    berikutnya + header/footer sederhana.
  * Tata letak mengalir (bukan halaman sampul terpisah) sehingga tidak ada
    halaman kosong yang tidak perlu.

Semua angka dibangun dari data analisis yang sedang aktif — tidak ada nilai
contoh/statis. Bila sebuah parameter tidak dapat dihitung, laporan
menjelaskan keterbatasannya secara jujur (tidak mengarang angka).
"""

import io
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY, TA_RIGHT
from reportlab.graphics.shapes import Drawing, PolyLine, Line, String, Rect
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                TableStyle, Image, XPreformatted)

from . import identitas_proyek
from . import qos_engine

PAGE_W, PAGE_H = A4
# Margin konsisten mengikuti dokumen formal (kira-kira 25 mm samping).
MARGIN = 25 * mm
USABLE_W = PAGE_W - 2 * MARGIN

# Palet formal (hitam-putih abu; garis tabel tegas sesuai dokumen kampus)
INK = colors.HexColor("#111111")
GREY = colors.HexColor("#555555")
LINE = colors.HexColor("#333333")
HEADBG = colors.HexColor("#e8e8e8")

F_BODY = "Times-Roman"
F_BOLD = "Times-Bold"
F_ITAL = "Times-Italic"
F_MONO = "Courier"


def _fmt_id(x, d=3):
    """Angka gaya Indonesia: ribuan titik, desimal koma."""
    if x is None:
        return "—"
    try:
        s = f"{float(x):,.{d}f}"
    except (TypeError, ValueError):
        return str(x)
    return s.replace(",", "@").replace(".", ",").replace("@", ".")


def _fmt_bytes(n):
    if n is None:
        return "—"
    n = float(n)
    for unit, fac in (("GB", 1024 ** 3), ("MB", 1024 ** 2), ("KB", 1024.0)):
        if n >= fac:
            return f"{_fmt_id(n / fac, 2)} {unit}"
    return f"{_fmt_id(n, 0)} Byte"


def _fmt_durasi(s):
    if s is None:
        return "—"
    s = float(s)
    h = int(s // 3600)
    m = int((s % 3600) // 60)
    sec = s % 60
    if h:
        return f"{h} jam {m} menit {_fmt_id(sec, 1)} detik"
    if m:
        return f"{m} menit {_fmt_id(sec, 1)} detik"
    return f"{_fmt_id(sec, 2)} detik"


def _fmt_bps(bps):
    if bps is None:
        return "—"
    b = float(bps)
    if b >= 1_000_000_000:
        return f"{_fmt_id(b / 1_000_000_000, 3)} Gbps"
    if b >= 1_000_000:
        return f"{_fmt_id(b / 1_000_000, 3)} Mbps"
    if b >= 1_000:
        return f"{_fmt_id(b / 1_000, 3)} Kbps"
    return f"{_fmt_id(b, 0)} bps"


# ---------------------------------------------------------------------------
# Gaya paragraf (keluarga Times — pengganti setia Times New Roman)
# ---------------------------------------------------------------------------
def _styles():
    S = {}
    # ---- kop surat (mengikuti dokumen resmi PNJ) ----
    S["kop_inst"] = ParagraphStyle("kop_inst", fontName=F_BOLD, fontSize=13,
                                   leading=16, alignment=TA_CENTER, textColor=INK)
    S["kop_kampus"] = ParagraphStyle("kop_kampus", fontName=F_BOLD, fontSize=14.5,
                                     leading=18, alignment=TA_CENTER, textColor=INK)
    S["kop_addr"] = ParagraphStyle("kop_addr", fontName=F_BODY, fontSize=10,
                                   leading=13, alignment=TA_CENTER, textColor=INK)
    # ---- judul & isi ----
    S["title"] = ParagraphStyle("title", fontName=F_BOLD, fontSize=14,
                                leading=18, alignment=TA_CENTER, textColor=INK)
    S["title_sub"] = ParagraphStyle("title_sub", fontName=F_BODY, fontSize=11.5,
                                    leading=15, alignment=TA_CENTER, textColor=GREY)
    S["date_right"] = ParagraphStyle("date_right", fontName=F_BODY, fontSize=11.5,
                                     leading=15, alignment=TA_RIGHT, textColor=INK)
    S["h1"] = ParagraphStyle("h1", fontName=F_BOLD, fontSize=12.5, leading=16,
                             spaceBefore=13, spaceAfter=5, textColor=INK)
    S["h2"] = ParagraphStyle("h2", fontName=F_BOLD, fontSize=11.5, leading=15,
                             spaceBefore=8, spaceAfter=4, textColor=INK)
    S["body"] = ParagraphStyle("body", fontName=F_BODY, fontSize=11.5,
                               leading=16.5, alignment=TA_JUSTIFY, spaceAfter=6,
                               textColor=INK)
    S["body_sm"] = ParagraphStyle("body_sm", fontName=F_BODY, fontSize=10.5,
                                  leading=14.5, alignment=TA_JUSTIFY, spaceAfter=5,
                                  textColor=INK)
    S["li"] = ParagraphStyle("li", fontName=F_BODY, fontSize=11.5, leading=16,
                             leftIndent=14, spaceAfter=4, alignment=TA_LEFT,
                             textColor=INK)
    S["note"] = ParagraphStyle("note", fontName=F_ITAL, fontSize=10, leading=13.5,
                               textColor=GREY, spaceAfter=5)
    S["note_ink"] = ParagraphStyle("note_ink", fontName=F_ITAL, fontSize=10,
                                   leading=13.5, textColor=INK, spaceAfter=5)
    S["mono"] = ParagraphStyle("mono", fontName=F_MONO, fontSize=7.2, leading=9.0,
                               textColor=INK)
    # V17 — gaya halaman Contoh Perhitungan Throughput: font isi laporan
    # (keluarga Times), warna hitam, ukuran konsisten dengan badan laporan.
    S["ct_h"] = ParagraphStyle("ct_h", fontName=F_BOLD, fontSize=11.5, leading=15,
                               textColor=INK, spaceBefore=6, spaceAfter=3)
    S["ct_body"] = ParagraphStyle("ct_body", fontName=F_BODY, fontSize=11.5,
                                  leading=16, textColor=INK, spaceAfter=2)
    S["ct_indent"] = ParagraphStyle("ct_indent", fontName=F_BODY, fontSize=11.5,
                                    leading=16, textColor=INK, leftIndent=58,
                                    spaceAfter=2)
    S["ct_li"] = ParagraphStyle("ct_li", fontName=F_BODY, fontSize=11.5,
                                leading=16, textColor=INK, leftIndent=14,
                                spaceAfter=2)
    S["tbl"] = ParagraphStyle("tbl", fontName=F_BODY, fontSize=10, leading=13,
                              textColor=INK)
    S["tbl_b"] = ParagraphStyle("tbl_b", fontName=F_BOLD, fontSize=10, leading=13,
                                textColor=INK)
    S["id_label"] = ParagraphStyle("id_label", fontName=F_BODY, fontSize=11.5,
                                   leading=15.5, textColor=INK)
    S["id_value"] = ParagraphStyle("id_value", fontName=F_BODY, fontSize=11.5,
                                   leading=15.5, textColor=INK)
    return S


# ---------------------------------------------------------------------------
# Grafik garis sederhana (ReportLab Graphics, tanpa dependency lain)
# ---------------------------------------------------------------------------
def _nice_max(v):
    if v is None or v <= 0:
        return 1.0
    exp = 10 ** (len(str(int(v))) - 1) if v >= 1 else 0.1
    for m in (1, 1.5, 2, 2.5, 3, 4, 5, 7.5, 10):
        if v <= m * exp:
            return m * exp
    return 10 * exp


def _chart(title, xs, ys, unit, width=USABLE_W, height=160,
           fmt_y=None, note_when_empty=None):
    """Grafik garis dari data AKTUAL. Nilai None memutus garis (jujur)."""
    d = Drawing(width, height)
    padL, padR, padT, padB = 56, 12, 20, 22
    pw, ph = width - padL - padR, height - padT - padB
    fy = fmt_y or (lambda v: _fmt_id(v, 0))
    # bingkai plot
    d.add(Rect(padL, padB, pw, ph, fillColor=None, strokeColor=LINE, strokeWidth=0.7))
    yv = [v for v in (ys or []) if v is not None]
    y_max = _nice_max(max(yv) * 1.08 if yv else 1.0)
    x_end = (max(xs) if xs else 1.0) or 1.0
    if x_end <= 0:
        x_end = 1.0
    X = lambda t: padL + (float(t) / x_end) * pw
    Y = lambda v: padB + (min(max(v, 0.0), y_max) / y_max) * ph

    for i in range(1, 4):                        # garis bantu horizontal
        y = padB + ph * i / 4.0
        d.add(Line(padL, y, padL + pw, y, strokeColor=colors.HexColor("#cccccc"),
                   strokeWidth=0.4))
        val = y_max * i / 4.0
        d.add(String(padL - 4, y - 3, fy(val), fontName=F_MONO,
                     fontSize=7.5, fillColor=INK, textAnchor="end"))
    d.add(String(padL - 4, padB - 3, fy(0), fontName=F_MONO,
                 fontSize=7.5, fillColor=INK, textAnchor="end"))

    if xs and ys and len(xs) == len(ys) and len(yv) > 0:
        seg = []
        for t, v in zip(xs, ys):
            if v is None:
                if len(seg) >= 2:
                    d.add(PolyLine(seg, strokeColor=colors.HexColor("#0e7490"),
                                   strokeWidth=1.0))
                seg = []
            else:
                seg.append((X(t), Y(v)))
        if len(seg) >= 2:
            d.add(PolyLine(seg, strokeColor=colors.HexColor("#0e7490"),
                           strokeWidth=1.0))
        # label sumbu X: pertama & terakhir
        d.add(String(padL, padB - 13, fy(xs[0]), fontName=F_MONO,
                     fontSize=7.5, fillColor=INK))
        d.add(String(padL + pw, padB - 13, fy(xs[-1]), fontName=F_MONO,
                     fontSize=7.5, fillColor=INK, textAnchor="end"))
    else:
        msg = note_when_empty or "Tidak ada data yang dapat digambar."
        d.add(String(padL + pw / 2, padB + ph / 2, msg, fontName=F_ITAL,
                     fontSize=9, fillColor=GREY, textAnchor="middle"))

    d.add(String(padL, height - 11, title, fontName=F_BOLD, fontSize=9.5,
                 fillColor=INK))
    if unit:
        d.add(String(padL + pw, height - 11, f"satuan: {unit}", fontName=F_ITAL,
                     fontSize=8.5, fillColor=INK, textAnchor="end"))
    return d


# ---------------------------------------------------------------------------
# Header / footer halaman lanjutan + kop surat halaman pertama
# ---------------------------------------------------------------------------
def _on_later(title_text):
    def _draw(canvas, doc):
        canvas.saveState()
        canvas.setFont(F_BODY, 8.5)
        canvas.setFillColor(GREY)
        canvas.drawString(MARGIN, PAGE_H - 13 * mm,
                          f"{identitas_proyek.NAMA_VERSI} — {title_text}")
        canvas.drawRightString(PAGE_W - MARGIN, PAGE_H - 13 * mm,
                               identitas_proyek.KELAS + " · " + identitas_proyek.KELOMPOK)
        canvas.setStrokeColor(LINE)
        canvas.setLineWidth(0.8)
        canvas.line(MARGIN, PAGE_H - 14.2 * mm, PAGE_W - MARGIN, PAGE_H - 14.2 * mm)
        canvas.setFont(F_BODY, 9)
        canvas.drawCentredString(PAGE_W / 2, 12 * mm, f"Halaman {canvas.getPageNumber()}")
        canvas.setFont(F_ITAL, 8)
        canvas.drawString(MARGIN, 12 * mm,
                          f"Dianalisis lokal — {identitas_proyek.NAMA_VERSI}")
        canvas.restoreState()
    return _draw


def _on_first(canvas, doc):
    """Halaman pertama: kop digambar sebagai flowables — tidak ada header."""
    return None


def _kop_surat(story, S):
    """Kop surat resmi PNJ (mengikuti 'contoh surat' dari pengguna).

    Logo resmi di kiri + teks instansi di tengah + baris alamat, ditutup
    garis tebal. Teks kop diambil PERSIS dari dokumen resmi yang diberikan
    pengguna (bukan identitas karangan). Logo hanya disertakan bila file
    resmi tersedia; aplikasi tidak pernah membuat logo tiruan.
    """
    logo = identitas_proyek.logo_pnj_path()
    kolom_kanan = [
        Paragraph(identitas_proyek.KOP_INSTANSI_1, S["kop_inst"]),
        Paragraph(identitas_proyek.KOP_INSTANSI_2, S["kop_inst"]),
        Paragraph(identitas_proyek.KOP_KAMPUS, S["kop_kampus"]),
        Paragraph(identitas_proyek.KOP_ALAMAT, S["kop_addr"]),
        Paragraph(identitas_proyek.KOP_TELEPON, S["kop_addr"]),
        Paragraph(identitas_proyek.KOP_LAMAN, S["kop_addr"]),
    ]
    if logo:
        try:
            # tinggi kop ± 30 mm; logo proporsional (rasio file 889x1056)
            img = Image(logo, width=23 * mm, height=27.3 * mm)
            img.hAlign = "LEFT"
            data = [[img, kolom_kanan]]
            t = Table(data, colWidths=[34 * mm, USABLE_W - 34 * mm])
            t.setStyle(TableStyle([
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("ALIGN", (0, 0), (0, 0), "LEFT"),
                ("LEFTPADDING", (0, 0), (0, 0), 0),
                ("RIGHTPADDING", (0, 0), (0, 0), 2),
                ("LEFTPADDING", (1, 0), (1, 0), 0),
                ("RIGHTPADDING", (1, 0), (1, 0), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]))
            story.append(t)
        except Exception:
            # logo tidak dapat dibaca → lanjut dengan teks saja (jujur)
            for p in kolom_kanan:
                story.append(p)
    else:
        for p in kolom_kanan:
            story.append(p)
    # garis tebal penutup kop + garis tipis di bawahnya (gaya dokumen resmi)
    rule = Table([[""]], colWidths=[USABLE_W], rowHeights=[1.5])
    rule.setStyle(TableStyle([
        ("LINEBELOW", (0, 0), (-1, -1), 1.6, INK),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0.5),
    ]))
    story.append(rule)
    story.append(Spacer(1, 6 * mm))


def _blok_tanggal(story, S, tanggal_label, tanggal_value):
    """Tanggal laporan di kanan atas (posisi tanggal pada dokumen resmi)."""
    story.append(Paragraph(f"{tanggal_value}", S["date_right"]))
    story.append(Spacer(1, 3 * mm))


def _blok_identitas(story, S):
    """Identitas penyusun — ringkas, proporsional, tidak memenuhi halaman."""
    rows = identitas_proyek.identitas_penyusun_pdf()
    data = [[Paragraph(str(k), S["id_label"]),
             Paragraph(":", S["id_label"]),
             Paragraph(str(v), S["id_value"])] for k, v in rows]
    t = Table(data, colWidths=[USABLE_W * 0.22, 10, USABLE_W * 0.68])
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 1.2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 1.2),
    ]))
    t.hAlign = "LEFT"
    story.append(t)


def _pembuka(story, S, judul, subjudul, tanggal_label, tanggal_value):
    """Pembuka laporan: kop surat → tanggal → judul → identitas penyusun."""
    _kop_surat(story, S)
    _blok_tanggal(story, S, tanggal_label, tanggal_value)
    story.append(Paragraph(judul, S["title"]))
    story.append(Spacer(1, 2.5 * mm))
    story.append(Paragraph(subjudul, S["title_sub"]))
    story.append(Spacer(1, 6 * mm))
    _blok_identitas(story, S)
    story.append(Spacer(1, 2.5 * mm))
    rule = Table([[""]], colWidths=[USABLE_W], rowHeights=[0.8])
    rule.setStyle(TableStyle([
        ("LINEBELOW", (0, 0), (-1, -1), 0.7, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0.5),
    ]))
    story.append(rule)
    story.append(Spacer(1, 3 * mm))


def _tbl(data, widths=None, small=False):
    """Tabel bergaris pembatas penuh, font Times, header abu-abu."""
    fs = 9 if small else 10
    st = [
        ("GRID", (0, 0), (-1, -1), 0.7, LINE),
        ("BACKGROUND", (0, 0), (-1, 0), HEADBG),
        ("FONTNAME", (0, 0), (-1, 0), F_BOLD),
        ("FONTNAME", (0, 1), (-1, -1), F_BODY),
        ("FONTSIZE", (0, 0), (-1, -1), fs),
        ("LEADING", (0, 0), (-1, -1), fs + 3),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle(st))
    return t


def _xml_esc(t):
    """Escape teks biasa untuk Paragraph (reportlab memerlukan XML valid)."""
    return (str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def _referensi_rows():
    # V17 — hanya DUA jurnal acuan (ETSI TR 101 329 dan Akbar et al. 2023
    # dihapus dari seluruh laporan sesuai permintaan).
    return [
        "Saskara, G. A. J., Listartha, I. M. E., Putra, I. P. S. D., & Kusuma, K. A. A. (2024). "
        "Evaluasi Kualitas Jaringan Undiksha Harmoni dengan Menggunakan Metode Quality of Service. "
        "JATI (Jurnal Teknologi dan Informasi), Vol. 14 No. 1, hlm. 50–61. DOI: 10.34010/jati.v14i1.11993 "
        "(dasar Persamaan 2 & Tabel 1 klasifikasi throughput; Tabel 2, 3 & 4 acuan delay, jitter, "
        "dan packet loss).",
        "Ridwan, M. H., Solehudin, A., & Rozikin, C. (2024). Analisis Quality of Service (QoS) "
        "Jaringan Wireless dengan Penerapan PCQ. JATI (Jurnal Mahasiswa Teknik Informatika), "
        "Vol. 8 No. 3, hlm. 3293–3309. DOI: 10.36040/jati.v8i3.9663.",
    ]


# ===========================================================================
# 1) LAPORAN ANALISIS FILE — HANYA 4 PARAMETER TIPHON (tanpa MQTT QoS 0/1)
# ===========================================================================
def build_laporan_analisis(data):
    """data = dict hasil dari blueprint RESULTS[rid]:
    {filename, filesize, filesize_human, format, format_label, linktype_note,
     analysis_time, parser_warnings, metrics, meta}"""
    m = data["metrics"]
    tp, lo, de, ji = m["throughput"], m["loss"], m["delay"], m["jitter"]
    mq = m.get("mqtt") or {}
    filter_text = mq.get("filter") or tp.get("filter") or "mqtt"
    sumber_label = mq.get("mode_label") or tp.get("mode_label") \
        or qos_engine.TP_MODE_LABELS.get(tp.get("mode") or "mqtt", filter_text)
    S = _styles()
    bio = io.BytesIO()
    doc = SimpleDocTemplate(
        bio, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN,
        topMargin=16 * mm, bottomMargin=18 * mm,
        title="Laporan Hasil Analisis QoS — " + identitas_proyek.NAMA_VERSI,
        author=identitas_proyek.PENGEMBANG)
    story = []

    tanggal_laporan = identitas_proyek.tanggal_laporan_id()
    _pembuka(
        story, S,
        "LAPORAN HASIL ANALISIS<br/>QUALITY OF SERVICE (QoS) — KLASIFIKASI TIPHON",
        f"{identitas_proyek.NAMA_TERINTEGRASI_VERSI} — analisis file capture "
        f"(PCAP/PCAPNG/CSV)",
        "Tanggal laporan", tanggal_laporan)

    # ---- 1. Pendahuluan ----
    story.append(Paragraph("1. Pendahuluan", S["h1"]))
    story.append(Paragraph(
        "Laporan ini menyajikan hasil pengukuran kualitas jaringan (Quality of Service/QoS) "
        "yang dilakukan secara lokal menggunakan " + identitas_proyek.NAMA_TERINTEGRASI_VERSI +
        ". Pengukuran dilakukan terhadap empat parameter QoS acuan TIPHON, yaitu throughput, "
        "packet loss, delay, dan jitter, yang dihitung dari file capture yang diunggah "
        "pengguna. Seluruh angka pada laporan ini diambil langsung dari hasil analisis yang "
        "sedang aktif pada aplikasi sehingga nilainya identik dengan tampilan Dashboard Hasil "
        "dan Detail Perhitungan.", S["body"]))
    story.append(Paragraph(
        "Laporan tidak memuat pembahasan pengujian MQTT QoS 0 dan QoS 1; fitur pengujian "
        "tersebut tetap tersedia di dalam aplikasi, namun berada di luar cakupan laporan "
        "TIPHON ini.", S["body"]))

    # ---- 2. Tujuan Analisis ----
    story.append(Paragraph("2. Tujuan Analisis", S["h1"]))
    story.append(Paragraph(
        "Analisis ini bertujuan untuk: (1) mengukur throughput dari file "
        "capture dengan sumber data " + str(sumber_label) + " — total byte dan "
        "jumlah paket hanya berasal dari paket pada sumber data tersebut, dengan ukuran "
        "frame konsisten statistik Wireshark; (2) menghitung packet loss apabila data "
        "paket dikirim dan diterima tersedia; (3) menghitung delay sebagai jeda kedatangan "
        "antar paket berurutan (inter-arrival time, rumus Delay = (Time 2 − Time 1) × 1000 "
        "sesuai alur file referensi 1552(2).csv); (4) menghitung jitter sebagai variasi "
        "delay antar paket (Jitter = ABS(Delay 2 − Delay 1)); serta (5) mengklasifikasikan "
        "hasil ke dalam kategori TIPHON sesuai standar acuan yang digunakan aplikasi.",
        S["body"]))

    # ---- 3. Metode dan Sumber Data Pengujian ----
    story.append(Paragraph("3. Metode dan Sumber Data Pengujian", S["h1"]))
    story.append(Paragraph(
        "Sumber data adalah file capture hasil unggahan pengguna yang dibaca langsung oleh "
        "aplikasi (format dikenali dari isi/signature file, bukan nama file). Analisis "
        "dijalankan sepenuhnya di komputer lokal; tidak ada data yang dikirim ke luar. "
        "Identitas sumber data dirinci pada tabel berikut.", S["body"]))
    story.append(_tbl([
        ["Atribut", "Keterangan"],
        ["Nama file", str(data.get("filename") or "—")],
        ["Ukuran", f"{data.get('filesize_human') or '—'} "
                   f"({_fmt_id(data.get('filesize'), 0)} byte)"],
        ["Format terdeteksi", str(data.get("format_label") or data.get("format") or "—")],
        ["Catatan link layer", str(data.get("linktype_note") or "—")],
        ["Sumber data throughput", str(sumber_label)],
        ["Aplikasi", f"{identitas_proyek.NAMA_TERINTEGRASI_VERSI}"],
        ["Waktu analisis", str(data.get("analysis_time") or "—") +
         " (waktu komputer lokal)"],
        ["Tanggal laporan", tanggal_laporan + " (otomatis saat laporan dibuat)"],
    ], [USABLE_W * 0.28, USABLE_W * 0.72]))
    story.append(Spacer(1, 4))
    kapasitas_txt = (tp.get("capacity_human") or
                     (_fmt_id(tp.get("capacity_bps"), 0) + " bps")) \
        if tp.get("capacity_bps") else "belum ditetapkan"
    story.append(Paragraph(
        "Klasifikasi throughput memerlukan kapasitas link. Pada analisis ini kapasitas "
        "link yang digunakan adalah " + kapasitas_txt +
        (f" — sumber: {tp.get('bandwidth_source')}." if tp.get("bandwidth_source") else
         ". Karena kapasitas link belum diisi pada halaman Analisis QoS, persentase dan "
         "kategori throughput tidak dihitung — aplikasi tidak menebak tanpa dasar hitung."),
        S["body_sm"]))

    # ---- 4. Hasil Analisis QoS (ringkasan) ----
    story.append(Paragraph("4. Hasil Analisis QoS", S["h1"]))
    # V17: label ringkas agar tidak bertabrakan dengan kolom nilai; label kolom
    # dibungkus Paragraph agar turun baris dengan rapi.
    if (tp.get("mode") or "mqtt") == "all":
        lbl_paket_sumber = "Paket semua trafik yang dianalisis (tanpa filter)"
        val_paket_sumber = f"{_fmt_id(mq.get('packets', 0), 0)} paket"
    else:
        lbl_paket_sumber = "Paket MQTT yang dianalisis (default)"
        val_paket_sumber = (f"{_fmt_id(mq.get('packets', 0), 0)} paket"
                            f" ({_fmt_id(mq.get('messages', 0), 0)} pesan MQTT)")
    story.append(_tbl([
        [Paragraph("Ukuran", S["tbl_b"]), Paragraph("Nilai", S["tbl_b"])],
        [Paragraph("Jumlah paket (seluruh trafik)", S["tbl"]),
         f"{_fmt_id(m.get('packets'), 0)}"
         + (f" ({_fmt_id(m.get('packets_no_ts'), 0)} tanpa timestamp)"
            if m.get("packets_no_ts") else "")],
        [Paragraph("Total data (seluruh trafik)", S["tbl"]),
         f"{_fmt_bytes(m.get('bytes'))} ({_fmt_id(m.get('bytes'), 0)} byte)"],
        [Paragraph("Durasi capture (seluruh trafik)", S["tbl"]),
         _fmt_durasi(m.get("duration_s"))],
        [Paragraph(lbl_paket_sumber, S["tbl"]), val_paket_sumber],
        [Paragraph("Total byte frame paket yang dianalisis", S["tbl"]),
         _fmt_bytes(mq.get("bytes", 0)) +
         f" ({_fmt_id(mq.get('bytes', 0), 0)} byte)"],
        [Paragraph("Durasi pengamatan throughput", S["tbl"]),
         _fmt_durasi(mq.get("duration_s"))],
        [Paragraph("Throughput", S["tbl"]), _fmt_bps(tp.get("bps"))],
    ], [USABLE_W * 0.40, USABLE_W * 0.60]))
    story.append(Spacer(1, 3))
    story.append(Paragraph(
        "Keterangan sumber data: " + str(sumber_label) + " — total byte, jumlah paket, "
        "dan durasi pengamatan throughput di atas hanya dihitung dari paket pada sumber "
        "data tersebut.", S["note"]))

    # ---- 5. Tabel Hasil Empat Parameter QoS ----
    story.append(Paragraph("5. Tabel Hasil Empat Parameter QoS", S["h1"]))
    hasil_tp = _fmt_bps(tp.get("bps"))
    if tp.get("pct") is not None:
        hasil_tp += f" ({_fmt_id(tp.get('pct'), 3)}% dari kapasitas link)"
    elif tp.get("bps") is None:
        hasil_tp = "Tidak dapat dihitung"
    kategori_tp = tp.get("category") or "Belum dapat diklasifikasi (kapasitas link belum diisi)"
    if lo.get("mode") == "manual" and lo.get("pct") is not None:
        hasil_lo = f"{_fmt_id(lo.get('pct'), 4)}% ({_fmt_id(lo.get('sent'), 0)} dikirim / " \
                   f"{_fmt_id(lo.get('received'), 0)} diterima)"
        kat_lo = lo.get("category") or "Di luar rentang matriks laporan"
    elif lo.get("pct") is not None:
        # mode indikator capture: estimasi, BUKAN packet loss end-to-end
        hasil_lo = (f"{_fmt_id(lo.get('pct'), 4)}% — estimasi indikator capture "
                    f"({lo.get('lost_indicators', 0)} indikator lost segment)")
        kat_lo = (lo.get("category") or "Belum dapat ditentukan") + " (estimasi capture)"
    else:
        hasil_lo = "Tidak dapat dihitung (data tidak mencukupi)"
        kat_lo = "Belum dapat ditentukan"
    delay_ok = de.get("avg_ms") is not None
    jitter_ok = ji.get("avg_ms") is not None
    story.append(_tbl([
        ["No.", "Parameter QoS", "Hasil Pengukuran", "Satuan", "Kategori"],
        ["1", "Throughput (MQTT)", hasil_tp, "bps",
         Paragraph(str(kategori_tp), S["tbl"])],
        ["2", "Packet Loss", Paragraph(hasil_lo, S["tbl"]), "%",
         Paragraph(str(kat_lo), S["tbl"])],
        ["3", "Delay (inter-arrival)",
         f"{_fmt_id(de.get('avg_ms'), 4)} ms" if delay_ok else "Tidak dapat dihitung",
         "ms", de.get("category") or "Belum dapat dihitung"],
        ["4", "Jitter",
         f"{_fmt_id(ji.get('avg_ms'), 4)} ms" if jitter_ok else "Tidak dapat dihitung",
         "ms", ji.get("category") or "Belum dapat dihitung"],
    ], [USABLE_W * 0.06, USABLE_W * 0.20, USABLE_W * 0.35, USABLE_W * 0.09,
        USABLE_W * 0.30], small=True))
    story.append(Spacer(1, 4))
    # V17 — catatan klasifikasi TANPA ETSI + keterangan estimasi indikator
    # tcp.analysis.lost_segment (poin permintaan Bagian 5).
    story.append(Paragraph(
        "Klasifikasi throughput mengikuti Tabel 1 jurnal Saskara et al. (2024) hlm. 53 dengan "
        "Persamaan 2 hlm. 54; klasifikasi packet loss, delay, dan jitter mengikuti matriks "
        "acuan yang dipakai aplikasi dan senada dengan Tabel 2 (delay, hlm. 54), Tabel 3 "
        "(jitter, hlm. 54), serta Tabel 4 (packet loss, hlm. 55) jurnal yang sama — tidak ada "
        "ambang baru.", S["note"]))
    if lo.get("mode") != "manual" and lo.get("pct") is not None:
        story.append(Paragraph(
            "Packet Loss pada tabel di atas adalah estimasi berdasarkan indikator capture "
            "tcp.analysis.lost_segment, bukan pengukuran packet loss end-to-end.", S["note"]))

    # ---- 5a. Contoh Perhitungan Throughput (dipertahankan — dirapikan V17) ----
    # V17: render memakai font isi laporan (keluarga Times), warna hitam,
    # dan perataan yang rapi — bukan lagi blok Courier kecil.
    try:
        from . import manual_calc as _mc
        _ct = _mc.contoh_throughput_block(m, str(data.get("filename") or ""))
    except Exception:
        _ct = None
    if _ct:
        story.append(Paragraph(_ct["judul"], S["h2"]))
        story.append(Paragraph(
            "Contoh perhitungan manual throughput dari file yang sama dengan tabel di atas — "
            "rumus, nilai diketahui, substitusi angka, dan hasil akhir. Seluruh angka "
            "dihitung dari file " + str(data.get("filename") or "—") + " yang benar-benar "
            "dianalisis, bukan angka statis.", S["body_sm"]))
        for _ln in _ct["lines"]:
            _t = _ln.rstrip()
            _s = _t.strip()
            if not _s:
                story.append(Spacer(1, 2.5))
            elif _s in ("Rumus:", "Diketahui:", "Substitusi:", "Hasil:"):
                story.append(Paragraph(_s, S["ct_h"]))
            elif _s.startswith("- "):
                story.append(Paragraph(_xml_esc(_s), S["ct_li"]))
            elif _s.startswith(("=", "≈")):
                story.append(Paragraph(_xml_esc(_s), S["ct_indent"]))
            elif _s.startswith("Angka dihitung") or _s.startswith("Angka tidak dikarang"):
                story.append(Paragraph(_xml_esc(_s), S["note_ink"]))
            else:
                story.append(Paragraph(_xml_esc(_t.strip()), S["ct_body"]))
        story.append(Spacer(1, 4))

    # ---- 6. Penjelasan Parameter ----
    story.append(Paragraph("6. Penjelasan Parameter QoS", S["h1"]))
    penjelasan_tp = (
        "Throughput menyatakan rata-rata jumlah data yang melewati jaringan per satuan "
        "waktu. Pada aplikasi ini throughput dihitung dari sumber data yang dipilih pengguna "
        "(" + str(sumber_label) + ") dengan rumus Throughput = (Total Byte × 8) / Durasi "
        "Pengamatan. Nilai " + _fmt_bps(tp.get("bps")) + " dihitung dari "
        f"{_fmt_id(mq.get('packets', 0), 0)} paket ({_fmt_bytes(mq.get('bytes', 0))} ukuran "
        f"frame) dalam durasi {_fmt_durasi(mq.get('duration_s'))}; ukuran byte memakai "
        "ukuran frame paket, konsisten dengan statistik Wireshark. " +
        (f"Terhadap kapasitas link {kapasitas_txt}, throughput mencapai "
         f"{_fmt_id(tp.get('pct'), 3)}% sehingga masuk kategori {tp.get('category')}."
         if tp.get("pct") is not None else
         "Persentase dan kategori throughput tidak dihitung karena kapasitas link belum "
         "diisi; nilai bps aktual tidak boleh langsung dibandingkan dengan persentase "
         "Tabel 1 jurnal."))
    if lo.get("mode") == "manual" and lo.get("pct") is not None:
        penjelasan_lo = (
            f"Packet loss dihitung dari data pengirim–penerima yang dimasukkan pengguna: "
            f"{_fmt_id(lo.get('sent'), 0)} paket dikirim, {_fmt_id(lo.get('received'), 0)} "
            f"paket diterima, sehingga {_fmt_id(lo.get('lost'), 0)} paket hilang "
            f"({_fmt_id(lo.get('pct'), 4)}%). Kategori: {kat_lo}.")
    elif lo.get("pct") is not None:
        penjelasan_lo = (
            f"Jumlah paket dikirim/diterima end-to-end tidak tersedia, sehingga packet loss "
            f"ditampilkan sebagai estimasi indikator capture: {lo.get('lost_indicators', 0)} "
            f"indikator lost segment dari {_fmt_id(m.get('packets'), 0)} paket "
            f"({_fmt_id(lo.get('pct'), 4)}%), dengan retransmission "
            f"{lo.get('retransmissions', 0)} dan duplicate ACK "
            f"{lo.get('duplicate_acks', 0)} dilaporkan terpisah. Angka ini BUKAN packet loss "
            "end-to-end dan tidak boleh disamakan dengannya.")
    else:
        penjelasan_lo = (
            "Packet loss tidak dapat dihitung karena data tidak mencukupi: jumlah paket "
            "dikirim/diterima tidak diisi dan tidak ada indikator capture yang dapat dibaca "
            "dari file. Rumus tetap tersedia pada fitur Detail Perhitungan aplikasi; bila "
            "jumlah paket dikirim dan diterima diketahui, nilai dapat dihitung melalui input "
            "manual pada halaman Analisis QoS laporan berikutnya.")
    penjelasan_de = (
        "Delay pada aplikasi ini adalah inter-arrival time: jeda kedatangan antar paket "
        "berurutan dari satu sisi capture, dihitung dengan rumus file referensi "
        "1552(2).csv — Delay = (Time 2 − Time 1) × 1000, dengan Time 2 = timestamp "
        "paket berikutnya dan Time 1 = timestamp paket sebelumnya. Baris pertama "
        "memiliki delay (paket #1 → #2); baris terakhir tidak memiliki paket "
        "berikutnya sehingga kosong. "
        + (f"Nilai rata-rata {_fmt_id(de.get('avg_ms'), 4)} ms dihitung dari "
           f"{de.get('n', 0)} sampel Delay valid (min "
           f"{_fmt_id(de.get('min_ms'), 4)} ms, maks {_fmt_id(de.get('max_ms'), 4)} ms). "
           if delay_ok else
           "Tidak dapat dihitung karena file tidak memiliki cukup paket bertimestamp. ") +
        "Nilai ini bukan one-way delay end-to-end pengirim → penerima. Tabel "
        "perhitungan Delay & Jitter per baris tersedia pada Detail Perhitungan "
        "aplikasi dan di dalam Download CSV Hasil QoS (bagian DELAY & JITTER).")
    penjelasan_ji = (
        "Jitter adalah variasi delay, dihitung sebagai nilai mutlak selisih dua delay "
        "berturut-turut (Jitter = ABS(Delay 2 − Delay 1), sama dengan alur file "
        "referensi 1552(2).csv). " +
        (f"Rata-rata {_fmt_id(ji.get('avg_ms'), 4)} ms dihitung dari {ji.get('n', 0)} sampel "
         f"Jitter valid (min {_fmt_id(ji.get('min_ms'), 4)} ms, maks {_fmt_id(ji.get('max_ms'), 4)} ms). "
         "Baris pertama tidak memiliki Delay sebelumnya sehingga jitter-nya kosong, "
         "tidak diisi angka karangan."
         if jitter_ok else
         "Tidak dapat dihitung karena tidak ada dua delay berturut-turut yang dapat "
         "dibentuk dari data."))
    for nama, isi in (("Throughput", penjelasan_tp), ("Packet Loss", penjelasan_lo),
                      ("Delay", penjelasan_de), ("Jitter", penjelasan_ji)):
        story.append(Paragraph(f"<b>{nama}.</b> {isi}", S["body"]))

    # ---- 7. Grafik Hasil Analisis (V17: sebelumnya bagian 8 — bagian 7 lama
    #         "Rumus dan Contoh Substitusi Angka" DIHAPUS dari PDF; fitur
    #         Detail Perhitungan & Contoh Perhitungan Manual pada aplikasi
    #         TIDAK diubah) ----
    story.append(Paragraph("7. Grafik Hasil Analisis", S["h1"]))
    g = m.get("grafik") or {}
    if g.get("tersedia"):
        gtps, giat = g["throughput"], g["iat"]
        story.append(_chart("A. Throughput vs Waktu — seluruh trafik (bin tetap 2,45 detik)",
                            gtps.get("waktu_s"), gtps.get("kbps"), "Kbps",
                            fmt_y=lambda v: _fmt_id(v, 0)))
        story.append(Spacer(1, 5))
        story.append(_chart("B. Rata-rata Jeda antar Paket (inter-arrival) vs Waktu",
                            giat.get("waktu_s"), giat.get("ms"), "ms",
                            fmt_y=lambda v: _fmt_id(v, 0)))
        for c in (g.get("catatan") or []):
            story.append(Paragraph(str(c), S["note"]))
    else:
        story.append(Paragraph(
            "Grafik bin waktu tidak dapat dihitung dari file ini (" +
            str(g.get("alasan") or "data tidak memenuhi syarat") +
            "). Grafik tidak digambar dengan data karangan.", S["body"]))

    # ---- 8. Klasifikasi Berdasarkan TIPHON (V17: sebelumnya bagian 9) ----
    story.append(Paragraph("8. Klasifikasi Berdasarkan TIPHON", S["h1"]))
    rows = [["Parameter", "Indeks", "Kategori", "Dasar klasifikasi"]]
    for nama, idx, cat, reason in (
            ("Throughput", tp.get("index"), tp.get("category"), tp.get("reason")),
            ("Packet Loss", lo.get("index"), lo.get("category"), lo.get("reason")),
            ("Delay", de.get("index"), de.get("category"), de.get("reason")),
            ("Jitter", ji.get("index"), ji.get("category"), ji.get("reason"))):
        rows.append([nama,
                     str(idx) if idx is not None else "—",
                     cat or "—",
                     Paragraph(str(reason or "—"), S["tbl"])])
    story.append(_tbl(rows, [USABLE_W * 0.15, USABLE_W * 0.09,
                             USABLE_W * 0.20, USABLE_W * 0.56], small=True))
    if m.get("overall_index") is not None:
        story.append(Spacer(1, 3))
        story.append(Paragraph(
            f"Indeks gabungan (informasi tambahan): {_fmt_id(m.get('overall_index'), 2)} — "
            "rata-rata indeks empat parameter, bukan bagian matriks laporan.", S["note"]))

    # ---- 9. Pembahasan Hasil (V17: sebelumnya bagian 10) ----
    story.append(Paragraph("9. Pembahasan Hasil", S["h1"]))
    pembahasan = []
    pembahasan.append(
        f"Pengujian dilakukan terhadap file {data.get('filename') or '—'} yang memuat "
        f"{_fmt_id(m.get('packets'), 0)} paket ({_fmt_bytes(m.get('bytes'))}) dalam durasi "
        f"{_fmt_durasi(m.get('duration_s'))}.")
    if tp.get("pct") is not None:
        pembahasan.append(
            f"Throughput MQTT {_fmt_bps(tp.get('bps'))} setara {_fmt_id(tp.get('pct'), 3)}% "
            f"dari kapasitas link {kapasitas_txt} dan tergolong kategori "
            f"{tp.get('category')} menurut Tabel 1 jurnal acuan.")
    elif tp.get("bps") is not None:
        pembahasan.append(
            f"Throughput MQTT tercatat {_fmt_bps(tp.get('bps'))}. Kategori belum dapat "
            "ditentukan karena kapasitas link belum diisi, sehingga klasifikasi tidak "
            "dilakukan tanpa dasar hitung.")
    else:
        pembahasan.append(
            f"Tidak ada paket pada sumber data throughput {sumber_label} pada file ini, sehingga "
            "throughput MQTT tidak dihitung — aplikasi tidak menyajikan angka throughput "
            "palsu. Pastikan capture memuat trafik MQTT atau sesuaikan filter.")
    if lo.get("mode") == "manual" and lo.get("pct") is not None:
        pembahasan.append(
            f"Packet loss {_fmt_id(lo.get('pct'), 4)}% (kategori {kat_lo}) dihitung dari "
            "data pengirim–penerima, sehingga hasilnya merupakan packet loss sesungguhnya "
            "pada jalur yang diuji.")
    elif lo.get("pct") is not None:
        pembahasan.append(
            "Packet loss hanya dapat ditampilkan sebagai estimasi indikator capture; untuk "
            "mendapat packet loss end-to-end yang sesungguhnya, jumlah paket dikirim dan "
            "diterima perlu dicatat dan dimasukkan melalui input manual.")
    else:
        pembahasan.append(
            "Packet loss tidak dinyatakan karena data tidak mencukupi — hal ini lebih jujur "
            "dibandingkan menyajikan angka tanpa dasar hitung.")
    if delay_ok and jitter_ok:
        pembahasan.append(
            f"Delay rata-rata (inter-arrival) {_fmt_id(de.get('avg_ms'), 4)} ms berada pada "
            f"kategori {de.get('category')}, dengan jitter rata-rata "
            f"{_fmt_id(ji.get('avg_ms'), 4)} ms pada kategori {ji.get('category')} menurut "
            "Matriks TIPHON. Semakin kecil kedua nilai, semakin stabil pengiriman paket.")
    elif delay_ok:
        pembahasan.append(
            f"Delay rata-rata {_fmt_id(de.get('avg_ms'), 4)} ms ({de.get('category')}), "
            "namun jitter belum dapat dihitung karena tidak ada dua delay berturut-turut.")
    else:
        pembahasan.append(
            "Delay dan jitter belum dapat dihitung karena file tidak memuat cukup paket "
            "bertimestamp berurutan.")
    for s in pembahasan:
        story.append(Paragraph(s, S["body"]))

    # ---- 10. Kesimpulan (V17: sebelumnya bagian 11) ----
    # Poin "Indeks gabungan" tidak diulang di kesimpulan (sudah ada sebagai
    # catatan informasi tambahan pada bagian 8) — permintaan Bagian 11.
    story.append(Paragraph("10. Kesimpulan", S["h1"]))
    for s in (m.get("conclusion") or []):
        if str(s).startswith("Indeks gabungan"):
            continue
        story.append(Paragraph("• " + str(s), S["li"]))

    # ---- 11. Keterbatasan Pengukuran (V17: sebelumnya bagian 12 — sekarang
    #         satu paragraf singkat sesuai permintaan) ----
    story.append(Paragraph("11. Keterbatasan Pengukuran", S["h1"]))
    story.append(Paragraph(
        "Hasil pengukuran ini memiliki keterbatasan yang perlu diperhatikan. Throughput "
        "dipengaruhi oleh pilihan sumber data dan kapasitas link yang diisi pengguna, dengan "
        "total byte memakai ukuran frame paket. Delay dan jitter dihitung dari pengamatan "
        "timestamp antar-paket pada satu sisi capture, sehingga bukan one-way delay/latency "
        "pengirim → penerima. Indikator tcp.analysis.lost_segment (bersama retransmission "
        "dan duplicate ACK) berasal dari satu titik capture dan bukan pengukuran packet loss "
        "end-to-end; paket tanpa timestamp tidak ikut dihitung pada delay/jitter. Seluruh "
        "hasil juga bergantung pada kualitas file capture yang diunggah (potongan capture, "
        "filter Wireshark, dan durasi pengambilan).", S["body"]))
    for w in (data.get("parser_warnings") or [])[:10]:
        story.append(Paragraph("Catatan parser: " + str(w), S["note"]))

    # ---- 12. Referensi (V17: sebelumnya bagian 13 — hanya dua jurnal) ----
    story.append(Paragraph("12. Referensi", S["h1"]))
    for i, r in enumerate(_referensi_rows(), 1):
        story.append(Paragraph(f"{i}. {r}", S["body_sm"]))

    doc.build(story, onFirstPage=_on_first,
              onLaterPages=_on_later("Laporan Analisis QoS TIPHON"))
    bio.seek(0)
    return bio


