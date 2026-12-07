# -*- coding: utf-8 -*-
"""
qos/blueprint.py — MINT QoS Analyzer V15 sebagai Blueprint di Dashboard MINT
============================================================================
QoS Analyzer (Steven Chandra Wijaya, Kelompok MINT) digabung ke dashboard
MINT sebagai Blueprint Flask di prefix /qos-app dan ditampilkan lewat menu
"QoS Analyzer" (halaman /qos-analyzer).

PERUBAHAN V15 (upgrade dari V14 — konsistensi perhitungan & format):
  * SUMBER DATA THROUGHPUT disederhanakan menjadi 2 opsi (mengganti preset
    filter V13/V14: PUBLISH only, CONNECT+CONNACK, PINGREQ+PINGRESP, dan
    custom):
      - "mqtt" : MQTT — Semua Paket MQTT (Default) — seluruh paket MQTT
                 yang terdeteksi, bukan hanya PUBLISH.
      - "all"  : Tanpa Filter Paket Data — Semua Paket.
    Pilihan HANYA memengaruhi Throughput; Packet Loss, Delay, dan Jitter
    tetap dihitung atas seluruh paket.
  * DELAY & JITTER per baris mengikuti alur file referensi 1552(2).csv:
    Delay = (Time 2 − Time 1) × 1000 dengan Time 2 = timestamp paket
    berikutnya dan Time 1 = timestamp paket sebelumnya (baris pertama
    memiliki delay, baris terakhir kosong); Jitter = ABS(Delay 2 − Delay 1)
    mulai baris kedua (baris pertama kosong). Endpoint /delayjitter/<rid>
    menyajikan tabel per baris + ringkasan (total sampel, total, rata-rata).
  * DOWNLOAD CSV HASIL QoS memuat RUMUS perhitungan sebagai teks yang
    terbaca di Microsoft Excel + tabel perhitungan Delay & Jitter lengkap
    per baris + Total/Average Delay & Jitter (modul csv_hasil.py). Struktur
    file: 1. SUMMARY, 2. THROUGHPUT, 3. PACKET LOSS, 4. DELAY & JITTER,
    5. MATRIKS TIPHON, 6. RAW DATA.
  * V16 — DOWNLOAD EXCEL (HASIL QoS) DIKEMBALIKAN dalam format .xlsx
    multi-sheet (modul excel_report.py): Summary, Throughput, Packet Loss,
    Delay, Jitter, Matriks TIPHON, Raw Data. Sheet DELAY & JITTER terpisah
    dengan susunan 11 kolom persis file referensi 1552.csv dan FORMULA
    Excel AKTIF (=(Time2−Time1)*1000, =ABS(Delay2−Delay1), SUM/AVERAGE);
    workbook diatur fullCalcOnLoad. Menggantikan tombol CSV Hasil QoS di
    UI (endpoint summary-csv tetap tersedia untuk kompatibilitas).
  * FITUR JARAK PENGUJIAN (1 meter / 10 meter) DIHAPUS SELURUHNYA: input,
    metadata hasil, label Dashboard, kolom export, dan baris PDF.
  * Tidak ada lagi halaman/endpoint Real-Time QoS (sudah dihapus sejak
    V11 — diperiksa ulang pada V15, tidak ada sisa endpoint aktif).
  * Hasil Dashboard, Detail Perhitungan, PDF, dan CSV menggunakan SATU
    sumber fungsi perhitungan (qos_engine.analyze + tabel_delay_jitter).

PERUBAHAN (riwayat V11 — fitur Monitoring QoS Realtime dihapus):
  * Seluruh fitur MONITORING QoS REALTIME pada modul QoS Analyzer dihapus
    (menu 03, halaman monitoring, gauge TIPHON realtime, grafik realtime,
    tabel riwayat sesi, laporan PDF monitoring, API /monitoring/*, modul
    realtime_monitor.py, dan pilihan network interface khusus fitur itu).
    Fitur realtime pada Dashboard MINT utama (PPS, node, anomali, Grafana,
    InfluxDB, Telegram) TIDAK tersentuh. Analisis file tetap utuh.
"""

import io
import os
import csv as csv_mod
import uuid
from datetime import datetime

from flask import (Blueprint, current_app, redirect, render_template, request,
                   jsonify, send_file, session)

from . import pcap_reader
from . import qos_engine
from . import pdf_report
from . import identitas_proyek
from . import manual_calc
from . import csv_hasil
try:
    from . import excel_report
    EXCEL_OK = True
except ModuleNotFoundError as _e:           # hanya bila openpyxl yang hilang
    if getattr(_e, "name", "") not in ("openpyxl", "openpyxl.styles", "openpyxl.utils"):
        raise
    EXCEL_OK = False

    class _ExcelTidakTersedia:
        """Pengganti excel_report: analisis tetap jalan, hanya unduhan Excel MQTT yang gagal."""
        def __getattr__(self, _nama):
            def _tolak(*_a, **_k):
                raise RuntimeError(
                    "Laporan Excel membutuhkan modul 'openpyxl'. Jalankan: pip install "
                    "openpyxl lalu mulai ulang dashboard. (Unduhan CSV tetap berfungsi.)")
            return _tolak
    excel_report = _ExcelTidakTersedia()
from . import konfigurasi_proyek
from . import mqtt_engine

URL_PREFIX = "/qos-app"
bp = Blueprint("qos", __name__, url_prefix=URL_PREFIX,
               static_folder="static", static_url_path="/static",
               template_folder="templates")

MAX_CONTENT_LENGTH = 200 * 1024 * 1024     # 200 MB (hanya rute /qos-app)

ALLOWED_EXT = {".pcap", ".pcapng", ".csv", ".cap"}

RESULTS = {}          # rid -> dict hasil analisis (disimpan di memori)
MAX_RESULTS = 8       # simpan hasil terbaru; yang lama dibuang agar memori aman

MQTT_RESULTS = {}     # mid -> hasil pengujian MQTT QoS 0/1 (disimpan di memori)
MAX_MQTT_RESULTS = 8

# ---------------------------------------------------------------------------
# Registry referensi PDF (semua tersimpan LOKAL di static/referensi/)
# Data bibliografi diambil dari dokumen aslinya, tidak dikarang.
# ---------------------------------------------------------------------------
HERE = os.path.dirname(os.path.abspath(__file__))
REF_DIR = os.path.join(HERE, "static", "referensi")
REF_REG = {
    # V17: referensi yang ditampilkan menjadi DUA jurnal (Saskara, Ridwan).
    # Entri "akbar" DIHAPUS dari registry sesuai permintaan (tautan Baca/Unduh
    # PDF Akbar tidak lagi ada di halaman Referensi); tautan lama ?buka=akbar
    # otomatis dialihkan ke jurnal saskara oleh referensi_buka_route(). File
    # PDF di folder static/referensi/ tidak dihapus (bukan bagian dari UI).
    # Matriks TIPHON dan seluruh rumus/klasifikasi QoS TIDAK berubah.
    "ridwan": {
        "file": "Ridwan_Solehudin_Rozikin_2024_JATI_QoS_PCQ_Kantor_Kecamatan_Kemang.pdf",
        "unduh": "Ridwan_Solehudin_Rozikin_2024_JATI_QoS_PCQ.pdf",
        "judul": ("Analisis Quality of Service (QoS) Jaringan Wireless dengan Penerapan "
                  "PCQ (Studi Kasus: Kantor Kecamatan Kemang)"),
        "badge": "Referensi 2 · Studi kasus QoS wireless",
    },
    "saskara": {
        "file": "Saskara_et_al_2024_JATI_V14N1_Evaluasi_QoS_Undiksha_Harmoni.pdf",
        "unduh": "Saskara_et_al_2024_JATI_V14N1_Evaluasi_QoS_Undiksha_Harmoni.pdf",
        "judul": ("Evaluasi Kualitas Jaringan Undiksha Harmoni dengan Menggunakan Metode "
                  "Quality of Service"),
        "badge": "Referensi 1 · Acuan throughput (Tabel 1 & Persamaan 2)",
    },
}


def _ref_path(rid):
    r = REF_REG.get(rid)
    if not r:
        return None
    p = os.path.join(REF_DIR, r["file"])
    return p if os.path.exists(p) else None


# ---------------------------------------------------------------------------
# Utilitas
# ---------------------------------------------------------------------------
def _remember(rid, payload):
    if len(RESULTS) >= MAX_RESULTS:
        oldest = next(iter(RESULTS))
        RESULTS.pop(oldest, None)
    RESULTS[rid] = payload


def _bad_request(msg, code=400):
    return jsonify(error=msg), code


def human_size(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.1f} {unit}".replace(",", "@").replace(".", ",").replace("@", ".")
        n /= 1024


def fmt_id_num(x, digits=4):
    """Angka bergaya Indonesia (koma desimal) untuk CSV; kosong bila None."""
    if x is None:
        return ""
    s = f"{float(x):,.{digits}f}"
    return s.replace(",", "@").replace(".", ",").replace("@", ".")


# ---------------------------------------------------------------------------
# Rute utama
# ---------------------------------------------------------------------------
@bp.route("/")
def index():
    """Halaman QoS Analyzer (SPA). ?embed=1 = tampilan di dalam menu QoS MINT."""
    embed = request.args.get("embed") == "1"
    return render_template("qos_app.html", qos_base=URL_PREFIX, embed=embed,
                           qos_versi=identitas_proyek.VERSI_TAMPIL,
                           qos_label_versi=identitas_proyek.LABEL_VERSI,
                           qos_versi_num=identitas_proyek.VERSI_APLIKASI,
                           qos_nama_versi=identitas_proyek.NAMA_VERSI,
                           qos_nama_terintegrasi=identitas_proyek.NAMA_TERINTEGRASI_VERSI)


@bp.route("/referensi")
def referensi_buka_route():
    """Tautan 'Baca jurnal' (klik tengah/tab baru) -> buka SPA di panel referensi."""
    buka = request.args.get("buka", "saskara")
    if buka not in REF_REG:
        buka = "saskara"
    return redirect(f"{URL_PREFIX}/?buka={buka}", code=302)


# ---------------------------------------------------------------------------
# V10 FIXED: FITUR KONFIGURASI BANDWIDTH PERMANEN DIHAPUS SEPENUHNYA.
# Rute /konfigurasi, /konfigurasi/simpan, /konfigurasi/hapus tidak ada lagi.
# Kapasitas link hanya dari input manual pada halaman Analisis QoS
# (Kbps/Mbps/Gbps) — tidak tersimpan.
# REVISI V11: fitur Monitoring QoS Realtime (rute /monitoring/*) dihapus.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Referensi PDF lokal (dibaca di dalam aplikasi / diunduh)
# ---------------------------------------------------------------------------
@bp.route("/referensi/pdf/<rid>")
def referensi_pdf_route(rid):
    """Sajikan PDF referensi secara INLINE untuk PDF Viewer in-app."""
    p = _ref_path(rid)
    if not p:
        return _bad_request("File PDF referensi tidak ditemukan di folder aplikasi "
                            "(static/referensi).", 404)
    return send_file(p, mimetype="application/pdf", as_attachment=False,
                     download_name=REF_REG[rid]["unduh"])


@bp.route("/referensi/unduh/<rid>")
def referensi_unduh_route(rid):
    """Unduh PDF referensi sebagai file."""
    p = _ref_path(rid)
    if not p:
        return _bad_request("File PDF referensi tidak ditemukan di folder aplikasi "
                            "(static/referensi).", 404)
    return send_file(p, mimetype="application/pdf", as_attachment=True,
                     download_name=REF_REG[rid]["unduh"])


# Kompatibilitas V3: tautan lama /jurnal/undiksha-harmoni dialihkan ke
# rute referensi V4/V5 agar tidak ada tautan yang mati.
@bp.route("/jurnal/undiksha-harmoni")
def jurnal_legacy_route():
    return redirect(URL_PREFIX + "/referensi/pdf/saskara", code=302)


@bp.route("/jurnal/undiksha-harmoni/unduh")
def jurnal_legacy_unduh_route():
    return redirect(URL_PREFIX + "/referensi/unduh/saskara", code=302)


@bp.route("/analyze", methods=["POST"])
def analyze_route():
    try:
        if "file" not in request.files:
            return _bad_request("Pilih file capture terlebih dahulu (.pcap, .pcapng, atau .csv).")
        f = request.files["file"]
        if not f or not f.filename:
            return _bad_request("Nama file kosong. Pilih file capture yang valid.")

        filename = f.filename
        ext = os.path.splitext(filename.lower())[1]
        raw = f.read()

        # ---- Validasi ukuran dan isi file ----
        if len(raw) == 0:
            return _bad_request("File kosong (0 byte). Periksa kembali file capture Anda.")
        if len(raw) > MAX_CONTENT_LENGTH:
            return _bad_request("File terlalu besar. Maksimal 200 MB.")
        if ext and ext not in ALLOWED_EXT:
            return _bad_request(
                f"Ekstensi '{ext}' tidak didukung. Gunakan .pcap, .pcapng, atau .csv. "
                "Catatan: sistem tetap memeriksa isi (signature) file, bukan hanya namanya.")

        # ---- Kapasitas link (V10 FIXED): HANYA input manual Analisis QoS ----
        # Persamaan 2 jurnal Saskara et al. (2024), hlm. 54:
        #   Persentase Throughput = (Throughput / Alokasi Bandwidth User) × 100%
        # Fitur penyimpanan bandwidth permanen (konfigurasi_jaringan.json dan
        # menu Konfigurasi Jaringan) telah DIHAPUS sesuai permintaan. Bila
        # input dikosongkan, persentase/kategori ditunda dengan pemberitahuan
        # (tidak ditebak).
        bw_raw = (request.form.get("bandwidth_value") or "").strip()
        bw_unit = (request.form.get("bandwidth_unit") or "").strip()
        capacity_bps = None
        bandwidth_source = None
        if bw_raw:
            capacity_bps, bw_err = konfigurasi_proyek.parse_bandwidth_manual(bw_raw, bw_unit)
            if bw_err:
                return _bad_request(f"Kapasitas link / bandwidth tidak valid: {bw_err}")
            bandwidth_source = konfigurasi_proyek.SUMBER_MANUAL
            current_app.logger.info("Kapasitas link dari input manual Analisis QoS: %s bps", capacity_bps)

        loss_mode = (request.form.get("loss_mode") or "auto").strip().lower()
        loss_sent = loss_received = None
        if loss_mode == "manual":
            try:
                loss_sent = int((request.form.get("loss_sent") or "").strip())
                loss_received = int((request.form.get("loss_received") or "").strip())
            except ValueError:
                return _bad_request(
                    "Input manual packet loss harus berupa angka bulat "
                    "(jumlah paket dikirim dan diterima).")
            if loss_sent <= 0:
                return _bad_request("Jumlah paket dikirim harus lebih besar dari 0.")
            if loss_received < 0:
                return _bad_request("Jumlah paket diterima tidak boleh negatif.")

        # ---- V15: Sumber data throughput — hanya 2 opsi ----
        #   "mqtt" = MQTT — Semua Paket MQTT (Default)
        #   "all"  = Tanpa Filter Paket Data — Semua Paket
        # Hanya memengaruhi Throughput; Packet Loss/Delay/Jitter tetap atas
        # seluruh paket. Preset lama (PUBLISH only, CONNECT+CONNACK,
        # PINGREQ+PINGRESP, custom) dihapus pada V15.
        tp_filter = (request.form.get("mqtt_filter") or "mqtt").strip().lower()
        if tp_filter not in ("mqtt", "all"):
            return _bad_request("Sumber data throughput tidak dikenal. Pilih "
                                "'MQTT — Semua Paket MQTT (Default)' atau "
                                "'Tanpa Filter Paket Data — Semua Paket'.")
        current_app.logger.info("Sumber data throughput: %s", tp_filter)

        # ---- Deteksi format dari SIGNATURE dan baca paket ----
        try:
            packets, meta = pcap_reader.read_capture(raw, filename)
        except pcap_reader.CaptureFormatError as e:
            return _bad_request(str(e))
        except MemoryError:
            return _bad_request("File terlalu besar untuk dibaca di memori. "
                                "Coba potong capture di Wireshark terlebih dahulu.")

        # ---- Hitung QoS ----
        try:
            rows, metrics = qos_engine.analyze(
                packets, capacity_bps=capacity_bps,
                loss_sent=loss_sent, loss_received=loss_received,
                source_name=filename, bandwidth_source=bandwidth_source,
                tp_filter=tp_filter)
        except ValueError as e:
            return _bad_request(str(e))

        rid = str(uuid.uuid4())
        _remember(rid, {
            "rows": rows, "metrics": metrics, "meta": meta,
            "filename": filename, "filesize": len(raw),
            "created": datetime.now(),
        })

        preview = [{k: v for k, v in row.items()} for row in rows[:25]]
        try:
            contoh_tp = manual_calc.contoh_throughput_block(metrics, filename)
        except Exception:
            current_app.logger.exception("Gagal menyusun contoh perhitungan throughput")
            contoh_tp = None
        return jsonify(
            id=rid,
            filename=filename,
            filesize=len(raw),
            filesize_human=human_size(len(raw)),
            format=meta.get("kind"),
            format_label=meta.get("label"),
            linktype_note=meta.get("linktype_note"),
            analysis_time=datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
            parser_warnings=meta.get("warnings", []),
            metrics=metrics,
            preview=preview,
            contoh_tp=contoh_tp,
        )
    except Exception as e:                       # jangan pernah crash
        current_app.logger.exception("Gagal menganalisis file")
        return _bad_request(
            f"Terjadi kesalahan internal saat menganalisis: {e}. "
            "File tidak diproses; coba file lain atau periksa formatnya.", 500)


@bp.route("/data/<rid>")
def data_route(rid):
    """Pagination tabel data paket (50 baris per halaman)."""
    res = RESULTS.get(rid)
    if not res:
        return _bad_request("Sesi analisis tidak ditemukan. Silakan unggah ulang file.", 404)
    try:
        offset = max(0, int(request.args.get("offset", 0)))
        limit = min(200, max(1, int(request.args.get("limit", 50))))
    except ValueError:
        return _bad_request("Parameter offset/limit tidak valid.")
    rows = res["rows"]
    data = rows[offset:offset + limit]
    return jsonify(total=len(rows), offset=offset, rows=data)


@bp.route("/manual/<rid>")
def manual_route(rid):
    """V7 — Contoh Perhitungan Manual (teks gaya CMD) dari hasil analisis aktif.

    Semua angka dibangun dari sesi analisis yang sama dengan hasil QoS
    (qos_engine) sehingga konsisten — tidak ada angka contoh/karangan.
    """
    res = RESULTS.get(rid)
    if not res:
        return _bad_request("Sesi analisis tidak ditemukan. Silakan unggah ulang file.", 404)
    try:
        payload = manual_calc.build_manual_calc(
            res["rows"], res["metrics"], res["meta"], res["filename"],
            human_size(res.get("filesize") or 0),
            res["created"].strftime("%d/%m/%Y %H:%M:%S"))
        if payload is None:
            return _bad_request("Hasil analisis tidak lengkap untuk perhitungan manual.", 404)
        return jsonify(payload)
    except Exception as e:                       # jangan pernah crash
        current_app.logger.exception("Gagal membuat contoh perhitungan manual")
        return _bad_request(
            f"Terjadi kesalahan saat menyusun contoh perhitungan manual: {e}", 500)


@bp.route("/delayjitter/<rid>")
def delayjitter_route(rid):
    """V15 — Tabel perhitungan Delay & Jitter (format file referensi
    1552(2).csv), paginasi 100 baris per halaman + ringkasan di bawah tabel.

    Kolom per baris: No, Time, time 2, time 1, delay, delay 1, delay 2,
    jitter — dihitung qos_engine.tabel_delay_jitter() dari hasil analisis
    yang sama dengan Dashboard, sehingga ringkasan (total & rata-rata) PASTI
    konsisten dengan tabel detail.
    """
    res = RESULTS.get(rid)
    if not res:
        return _bad_request("Sesi analisis tidak ditemukan. Silakan unggah ulang file.", 404)
    try:
        offset = max(0, int(request.args.get("offset", 0)))
        limit = min(500, max(1, int(request.args.get("limit", 100))))
    except ValueError:
        return _bad_request("Parameter offset/limit tidak valid.")
    try:
        tbl, summary = qos_engine.tabel_delay_jitter(res["rows"])
    except Exception:
        current_app.logger.exception("Gagal menyusun tabel Delay & Jitter")
        return _bad_request("Tabel Delay & Jitter tidak dapat disusun dari hasil analisis ini.", 500)
    data = tbl[offset:offset + limit]
    return jsonify(total=len(tbl), offset=offset, limit=limit,
                   rows=data, summary=summary)


@bp.route("/export/<rid>/<kind>")
def export_route(rid, kind):
    res = RESULTS.get(rid)
    if not res:
        return _bad_request("Sesi analisis tidak ditemukan. Silakan unggah ulang file.", 404)

    rows, metrics = res["rows"], res["metrics"]
    filename = res["filename"]
    base = "MINT_QoS_" + datetime.now().strftime("%Y%m%d_%H%M%S")

    # ---- V16: Download Excel (Hasil QoS) DIKEMBALIKAN — workbook .xlsx
    # multi-sheet (Summary/Throughput/Packet Loss/Delay/Jitter/Matriks
    # TIPHON/Raw Data) dengan FORMULA Excel aktif pada sheet DELAY & JITTER
    # (terpisah) beserta SUM/AVERAGE Total & Rata-rata. Numerasi diambil dari
    # hasil analisis yang SAMA dengan Dashboard/PDF/CSV (satu sumber angka).
    if kind == "xlsx":
        if not EXCEL_OK:
            return _bad_request(
                "Laporan Excel membutuhkan modul 'openpyxl'. Jalankan: pip install "
                "openpyxl lalu mulai ulang dashboard. (Unduhan CSV tetap berfungsi.)", 500)
        try:
            bio = excel_report.build_excel(rows, metrics, res["meta"], filename,
                                           filesize=res.get("filesize"))
        except Exception:
            current_app.logger.exception("Gagal membuat Excel hasil QoS")
            return _bad_request("Gagal membuat file Excel hasil QoS.", 500)
        return send_file(bio, as_attachment=True,
                         download_name=base + "_hasil_qos.xlsx",
                         mimetype="application/vnd.openxmlformats-officedocument"
                                  ".spreadsheetml.sheet")

    if kind == "csv":
        # CSV data paket lengkap + kolom delay/jitter hasil perhitungan +
        # V13: penanda paket yang lolos filter MQTT throughput.
        # Delimiter titik koma + CRLF + UTF-8 BOM agar terbaca benar oleh
        # Microsoft Excel dengan regional setting Indonesia.
        out = io.StringIO()
        w = csv_mod.writer(out, delimiter=";", lineterminator="\r\n")
        w.writerow(["No.", "Time (s)", "Source", "Destination", "Protocol",
                    "Length (bytes)", "MQTT (filter)", "Delay (ms)", "Jitter (ms)", "Info"])
        for r in rows:
            w.writerow([r["no"],
                        f"{r['time_s']:.7f}".replace(".", ",") if r["time_s"] is not None else "",
                        r["src"], r["dst"], r["protocol"], r["length"],
                        r.get("mqtt", ""),
                        f"{r['delay_ms']:.4f}".replace(".", ",") if r["delay_ms"] is not None else "",
                        f"{r['jitter_ms']:.4f}".replace(".", ",") if r["jitter_ms"] is not None else "",
                        r.get("info", "")])
        bio = io.BytesIO(out.getvalue().encode("utf-8-sig"))
        return send_file(bio, as_attachment=True, download_name=base + "_data_paket.csv",
                         mimetype="text/csv")

    if kind == "summary-csv":
        # V15 — CSV Hasil QoS dengan RUMUS TERCANTUM LANGSUNG di dalam file
        # + tabel perhitungan Delay & Jitter per baris (format referensi
        # 1552(2).csv). Struktur 6 bagian: SUMMARY, THROUGHPUT, PACKET LOSS,
        # DELAY & JITTER, MATRIKS TIPHON, RAW DATA. Dibangun oleh csv_hasil
        # dari hasil analisis yang SAMA dengan Dashboard (satu sumber angka).
        # Delimiter titik koma + CRLF + UTF-8 BOM agar langsung rapi saat
        # dibuka di Microsoft Excel (regional Indonesia).
        # V16: tombol UI digantikan Download Excel (.xlsx multi-sheet dengan
        # formula aktif) — endpoint ini dipertahankan untuk kompatibilitas.
        bio = csv_hasil.build_csv_hasil(rows, metrics, res["meta"], filename)
        return send_file(bio, as_attachment=True, download_name=base + "_hasil_qos.csv",
                         mimetype="text/csv")

    return _bad_request("Jenis export tidak dikenal.", 400)


# ---------------------------------------------------------------------------
# MQTT QoS Testing — API & export
# ---------------------------------------------------------------------------
def _mqtt_public(s):
    """Ringkas hasil satu tingkat QoS untuk respons JSON (buang data berat)."""
    out = {k: v for k, v in s.items()
           if k not in ("raw_messages", "messages", "publishes", "pubacks",
                        "publish_ts", "rumus")}
    return out


def _remember_mqtt(mid, payload):
    if len(MQTT_RESULTS) >= MAX_MQTT_RESULTS:
        oldest = next(iter(MQTT_RESULTS))
        MQTT_RESULTS.pop(oldest, None)
    MQTT_RESULTS[mid] = payload


@bp.route("/mqtt/analyze", methods=["POST"])
def mqtt_analyze_route():
    """Analisis pengujian MQTT QoS 0 / QoS 1 dari unggahan pengguna."""
    try:
        def _slot(prefix):
            out = {}
            for role in ("publisher", "subscriber", "capture"):
                f = request.files.get(f"{prefix}_{role}")
                if f and f.filename and len(f.read()) > 0:
                    f.seek(0)
                    out[role] = (f.filename, f.read())
            return out

        payload = {"qos0": _slot("qos0"), "qos1": _slot("qos1")}
        if not payload["qos0"] and not payload["qos1"]:
            return _bad_request("Belum ada file yang diunggah. Isi minimal satu slot "
                                "data (log publisher, log subscriber, atau capture) untuk "
                                "QoS 0 dan/atau QoS 1.")

        result = mqtt_engine.analyze_payload(payload)
        if not result["comparison"]["available"]:
            return _bad_request("File yang diunggah tidak memuat data pengujian yang dapat "
                                "dipahami. Pastikan log memuat device dan seq (lihat panduan "
                                "di halaman MQTT QoS Testing), atau gunakan PCAP/PCAPNG/CSV.")

        mid = str(uuid.uuid4())
        _remember_mqtt(mid, result)
        judul = (request.form.get("judul") or "").strip()
        return jsonify(
            id=mid,
            judul=judul,
            analysis_time=datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
            qos0=_mqtt_public(result["qos0"]),
            qos1=_mqtt_public(result["qos1"]),
            comparison=result["comparison"],
            conclusion=result["conclusion"],
            warnings=result["warnings"],
            referensi=result["referensi"],
        )
    except Exception as e:
        current_app.logger.exception("Gagal menganalisis pengujian MQTT")
        return _bad_request(f"Terjadi kesalahan internal saat menganalisis pengujian MQTT: {e}", 500)


@bp.route("/mqtt/export/<mid>/<kind>")
def mqtt_export_route(mid, kind):
    """Export hasil pengujian MQTT: Excel, CSV ringkasan, CSV perbandingan, CSV data pesan."""
    res = MQTT_RESULTS.get(mid)
    if not res:
        return _bad_request("Sesi pengujian MQTT tidak ditemukan. Jalankan ulang pengujian.", 404)
    base = "MINT_MQTT_QoS_" + datetime.now().strftime("%Y%m%d_%H%M%S")

    if kind == "xlsx":
        try:
            bio = excel_report.build_mqtt_excel(res)
        except Exception as e:
            current_app.logger.exception("Gagal membuat Excel MQTT")
            return _bad_request(f"Gagal membuat file Excel MQTT: {e}", 500)
        return send_file(bio, as_attachment=True,
                         download_name=base + "_laporan.xlsx",
                         mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")

    def _idn(v, d=2):
        if v is None:
            return ""
        s = f"{float(v):,.{d}f}" if isinstance(v, (int, float)) else str(v)
        return s.replace(",", "@").replace(".", ",").replace("@", ".")

    if kind in ("csv", "compare-csv"):
        out = io.StringIO()
        w = csv_mod.writer(out, delimiter=";", lineterminator="\r\n")
        w.writerow(["Laporan Pengujian MQTT", identitas_proyek.NAMA_VERSI])
        w.writerow(["Penyusun", f"{identitas_proyek.PENGEMBANG} — NIM "
                    f"{identitas_proyek.NIM_PENGEMBANG} ({identitas_proyek.KELAS})"])
        w.writerow(["Aplikasi", identitas_proyek.NAMA_TERINTEGRASI_VERSI])
        w.writerow(["Waktu", datetime.now().strftime("%d/%m/%Y %H:%M:%S")])
        w.writerow([])
        w.writerow(["Parameter", "QoS 0", "QoS 1", "Keterangan"])
        for label, v0, v1, ket in res["comparison"]["rows"]:
            w.writerow([label, v0 if v0 != "—" else "", v1 if v1 != "—" else "", ket])
        w.writerow([])
        w.writerow(["Kesimpulan (berdasarkan data aktual)"])
        for s in res["conclusion"]:
            w.writerow(["", s])
        w.writerow([])
        w.writerow(["Referensi", res["referensi"]])
        bio = io.BytesIO(out.getvalue().encode("utf-8-sig"))
        return send_file(bio, as_attachment=True,
                         download_name=base + "_perbandingan.csv", mimetype="text/csv")

    if kind == "data-csv":
        out = io.StringIO()
        w = csv_mod.writer(out, delimiter=";", lineterminator="\r\n")
        w.writerow(["Tingkat", "Waktu (epoch s)", "Sumber", "Device", "Seq", "Jenis", "QoS", "Packet ID"])
        n_rows = 0
        for key in ("qos0", "qos1"):
            lvl = res.get(key) or {}
            for m in (lvl.get("raw_messages") or [])[:20000]:
                w.writerow([lvl.get("label"), _idn(m.get("waktu"), 6), m.get("sumber"),
                            m.get("device") or "", m.get("seq") if m.get("seq") is not None else "",
                            m.get("jenis"), m.get("qos") if m.get("qos") is not None else "",
                            m.get("packet_id") if m.get("packet_id") is not None else ""])
                n_rows += 1
        if n_rows == 0:
            w.writerow(["Tidak ada data pesan — unggah log/capture agar data mentah terekspor"])
        bio = io.BytesIO(out.getvalue().encode("utf-8-sig"))
        return send_file(bio, as_attachment=True,
                         download_name=base + "_data_pesan.csv", mimetype="text/csv")

    return _bad_request("Jenis export MQTT tidak dikenal.", 400)



@bp.route("/laporan/pdf/<rid>")
def laporan_pdf_route(rid):
    """LAPORAN PDF ANALISIS FILE (PCAP/PCAPNG/CSV) — hanya 4 parameter TIPHON.
    Angka laporan identik dengan Dashboard Hasil & Detail Perhitungan karena
    dibangun dari hasil qos_engine.analyze() yang sama yang tersimpan pada
    sesi analisis. Tidak memuat pembahasan MQTT QoS 0/1."""
    res = RESULTS.get(rid)
    if not res:
        return _bad_request("Hasil analisis tidak ditemukan. Lakukan analisis "
                            "terlebih dahulu di menu Analisis QoS.", 404)
    try:
        meta = res.get("meta") or {}
        pdf_data = dict(res)
        pdf_data["filesize_human"] = human_size(res.get("filesize") or 0)
        pdf_data["format"] = meta.get("kind")
        pdf_data["format_label"] = meta.get("label")
        pdf_data["linktype_note"] = meta.get("linktype_note")
        pdf_data["parser_warnings"] = meta.get("warnings", [])
        pdf_data["analysis_time"] = (res.get("created") or datetime.now()) \
            .strftime("%d/%m/%Y %H:%M:%S")
        bio = pdf_report.build_laporan_analisis(pdf_data)
        # Nama file otomatis sesuai format permintaan V11, contoh:
        # Laporan_QoS_TIPHON_Steven_Chandra_Wijaya_2026-11-20.pdf
        fname = ("Laporan_QoS_TIPHON_Steven_Chandra_Wijaya_"
                 + datetime.now().strftime("%Y-%m-%d") + ".pdf")
        return send_file(bio, as_attachment=True, download_name=fname,
                         mimetype="application/pdf")
    except Exception as e:
        current_app.logger.exception("Gagal membuat laporan PDF analisis")
        return _bad_request(f"Gagal membuat laporan PDF analisis: {e}", 500)


@bp.errorhandler(413)
def too_large(e):
    return _bad_request("File terlalu besar (maksimal 200 MB). Potong capture di Wireshark "
                        "atau gunakan file yang lebih kecil.", 413)


# ---------------------------------------------------------------------------
# Pengaman integrasi: login MINT + CSRF + batas ukuran unggah
# ---------------------------------------------------------------------------
@bp.before_request
def _guard():
    # 1) hanya pengguna yang sudah login di Dashboard MINT
    if not session.get("user"):
        if request.endpoint in ("qos.index", "qos.referensi_buka_route"):
            return redirect("/login?next=/qos-analyzer")
        return jsonify(error="Sesi login berakhir. Muat ulang halaman dan masuk lagi."), 401
    if request.method == "POST":
        # 2) CSRF: token sesi MINT harus dikirim sebagai header X-CSRF-Token
        tok = request.headers.get("X-CSRF-Token", "")
        if not tok or tok != session.get("_csrf"):
            return _bad_request("Token keamanan tidak valid. Muat ulang halaman QoS "
                                "lalu coba lagi.", 403)
        # 3) batas 200 MB khusus QoS (tidak mengubah batas aplikasi MINT lain)
        cl = request.content_length
        if cl is not None and cl > MAX_CONTENT_LENGTH:
            return too_large(None)
        try:                                   # Flask >= 3.1: batas per-request
            request.max_content_length = MAX_CONTENT_LENGTH
        except Exception:
            pass
    return None


def info_status():
    """Ringkasan untuk halaman /qos-analyzer MINT (tanpa efek samping)."""
    return {"versi": identitas_proyek.LABEL_VERSI, "prefix": URL_PREFIX}
