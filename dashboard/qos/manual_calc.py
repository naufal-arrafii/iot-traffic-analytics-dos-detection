# -*- coding: utf-8 -*-
"""
manual_calc.py — Contoh Perhitungan Manual (BARU V7, dipertahankan) MINT QoS Analyzer
======================================================================
Developed by Steven Chandra Wijaya — MINT QoS Analyzer, Versi 15.0
Kelompok MINT — IoT Traffic Analytics (PBL: Traffic Generator & Traffic Analyzer)

Fitur V7: menampilkan PROSES perhitungan QoS secara manual (teks gaya
Command Prompt Windows) dari data asli file yang sedang dianalisis, untuk:
  - memeriksa ulang hasil perhitungan aplikasi,
  - membandingkan hasil dengan data Wireshark,
  - bahan validasi laporan PBL,
  - memahami asal nilai throughput, packet loss, delay, dan jitter.

BARU V14: blok "Contoh Perhitungan Throughput MQTT" (fungsi
contoh_throughput_block) dengan format ringkas — Rumus / Diketahui /
Substitusi / Hasil (x,xx bps ≈ pembulatan, plus konversi Kbps/Mbps bila
sesuai — V17) — ditampilkan DI BAWAH TABEL
HASIL pada Dashboard Hasil, laporan PDF, dan sheet THROUGHPUT Excel, dengan
angka aktual file yang dianalisis (bukan angka statis).

PRINSIP WAJIB (tidak boleh dilanggar):
  1. Semua angka diambil dari hasil analisis aktif (metrics + rows dari
     qos_engine.analyze) — TIDAK ADA angka contoh/karangan.
  2. Bila data tidak cukup (mis. packet loss tanpa data pengirim-penerima),
     tampilkan keterangan "TIDAK DAPAT DIHITUNG SECARA VALID" beserta
     alasannya — BUKAN angka palsu.
  3. Metode & rumus PERSIS sama dengan qos_engine.py (V15 — alur file
     referensi 1552(2).csv):
        Throughput (bps) = (Total Byte × 8) / Durasi Pengamatan
                           — sumber data pilihan: MQTT Semua Paket MQTT (default)
                             atau Tanpa Filter — Semua Paket; ukuran FRAME
                             (konsisten statistik Wireshark)
        Delay (ms)       = (Time 2 − Time 1) × 1000  (Time 2 = paket berikutnya,
                           Time 1 = paket sebelumnya — inter-arrival)
        Jitter (ms)      = ABS(Delay 2 − Delay 1)
        Packet Loss (%)  = ((Dikirim − Diterima) / Dikirim) × 100%
     sehingga hasil manual KONSISTEN dengan hasil QoS aplikasi, sambil
     tetap menjelaskan perbedaan definisi (inter-arrival vs one-way latency,
     indikator capture vs packet loss end-to-end).
  4. Tampilan menyertakan substitusi angka tahap demi tahap hingga hasil
     akhir, siap disalin sebagai teks polos (Notepad / dokumen laporan).

Modul ini MURNI pembangun teks dari hasil qos_engine: tidak mengubah
perhitungan apa pun pada qos_engine.py / app.py / fitur V5 & V6
(grafik trafik, porsi protokol, dst.).
"""

from . import qos_engine

# Lebar kolom label pada blok teks (rapi seperti tampilan CMD).
_LABEL_W = 17
_INDENT = " " * 12          # lekukan baris "= ..." pada substitusi angka
_SEP_BAGIAN = "-" * 79      # pemisah antar bagian [1]..[4]
_SEP_TEBAL = "=" * 79       # garis header/footer


def _line(label, value):
    """Baris "Label            : nilai" dengan kolom label rata."""
    return f"{label.ljust(_LABEL_W)} : {value}"


def _fmt_bytes(n):
    return f"{n:,} Byte".replace(",", ".")


def _fmt_int(n):
    if n is None:
        return "—"
    if isinstance(n, float) and float(n).is_integer():
        n = int(n)      # kapasitas link dsb. datang sebagai float (1_000_000.0)
    return f"{n:,}".replace(",", ".")


def _f(x, d):
    """Format angka gaya Indonesia (fmt_id qos_engine); None → '—'."""
    return qos_engine.fmt_id(x, d)


# ---------------------------------------------------------------------------
# Header + keterangan sumber data (semua dari hasil analisis aktif)
# ---------------------------------------------------------------------------
def _header():
    from . import identitas_proyek
    return [
        f"{identitas_proyek.NAMA_VERSI.upper()} - MANUAL CALCULATION",
        _SEP_TEBAL,
    ]


def _sumber_lines(metrics, meta, filename, filesize_human, analysis_time):
    tp = metrics["throughput"]
    mq = metrics.get("mqtt") or {}
    bw_src = tp.get("bandwidth_source") or ""
    if "—" in bw_src:                 # sumber panjang dipendekkan agar teks CMD rapi
        bw_src = bw_src.split("—")[0].strip()
    cap_line = (
        f"{tp.get('capacity_human') or _f(tp['capacity_bps'], 0) + ' bps'} "
        f"({_fmt_int(tp['capacity_bps'])} bps) — {bw_src}"
    ) if tp.get("capacity_bps") else (
        "Belum ditetapkan — persentase throughput & porsi bandwidth "
        "tidak dihitung (tidak dikarang)")
    lines = [
        _line("Sumber Data", filename),
        _line("Format File", meta.get("label") or meta.get("kind") or "-"),
        _line("Ukuran File", filesize_human),
        _line("Jumlah Paket", (
            f"{_fmt_int(metrics['packets'])} (bertimestamp: "
            f"{_fmt_int(metrics['packets_timed'])}, tanpa timestamp: "
            f"{_fmt_int(metrics['packets_no_ts'])})")),
        _line("Total Byte", _fmt_bytes(metrics["bytes"])),
        _line("Durasi Capture", (
            f"{_f(metrics['duration_s'], 6)} Second" if metrics["duration_s"] is not None
            else "— (tidak dapat dihitung)")),
        _line("Sumber Throughput (V15)", (
            (mq.get("mode_label") or tp.get("mode_label") or "MQTT — Semua Paket MQTT")
            + f" — {_fmt_int(mq.get('packets', 0))} paket / {_fmt_int(mq.get('bytes', 0))} byte frame")),
        _line("Durasi Pengamatan TP", (
            f"{_f(mq.get('duration_s'), 6)} Second" if mq.get("duration_s") is not None
            else "—")),
        _line("Kapasitas Link", cap_line),
        _line("Waktu Analisis", analysis_time),
        "",
        "Seluruh angka pada layar ini dihitung dari data asli file di atas —",
        "BUKAN angka contoh. Metode dan rumus sama dengan hasil QoS aplikasi",
        "(qos_engine.py) sehingga hasil manual dan aplikasi dapat dibandingkan.",
    ]
    return lines


# ---------------------------------------------------------------------------
# [1] THROUGHPUT
# ---------------------------------------------------------------------------
def _bagian_throughput(metrics):
    tp = metrics["throughput"]
    mq = metrics.get("mqtt") or {}
    mode = tp.get("mode") or mq.get("mode") or "mqtt"
    filter_text = mq.get("filter") or tp.get("filter") or "mqtt"
    mqtt_bytes = tp.get("mqtt_bytes")
    mqtt_duration = tp.get("mqtt_duration_s")
    bps = tp["bps"]
    detail, ringkas = [], []
    if mode == "all":
        detail.append("[1] THROUGHPUT (V15 — sumber: SEMUA PAKET, tanpa filter)")
        ringkas.append("[1] THROUGHPUT (SEMUA PAKET)")
        lbl_paket, lbl_byte, lbl_dur = "Paket", "Total Byte", "Durasi"
        judul_rumus = "Throughput = (Total Byte Semua Paket x 8) / Durasi Pengamatan (detik)"
    else:
        detail.append("[1] THROUGHPUT MQTT (V15 — seluruh paket MQTT terdeteksi)")
        ringkas.append("[1] THROUGHPUT MQTT")
        lbl_paket, lbl_byte, lbl_dur = "Paket MQTT", "Total Byte MQTT", "Durasi Paket MQTT"
        judul_rumus = "Throughput = (Total Byte Paket MQTT x 8) / Durasi Paket MQTT (detik)"

    if bps is None:
        if (mqtt_bytes or 0) <= 0 and tp.get("mqtt_packets", 0) == 0:
            alasan = ("Tidak ada paket pada sumber data throughput yang dipilih — throughput "
                      "tidak dihitung (tidak ada angka palsu).")
        elif (mqtt_duration is None or mqtt_duration <= 0) and tp.get("mqtt_packets", 0) > 0:
            alasan = ("Durasi pengamatan 0 detik (semua paket bertimestamp sama) — "
                      "pembagian dengan nol tidak mungkin.")
        else:
            alasan = "Durasi pengamatan atau total byte tidak valid."
        detail += [
            f"Sumber Throughput: {filter_text}",
            lbl_paket.ljust(17) + ": " + _fmt_int(tp.get("mqtt_packets", 0)) + " paket",
            lbl_byte.ljust(17) + ": " + _fmt_bytes(mqtt_bytes or 0),
            lbl_dur.ljust(17) + ": " + (_f(mqtt_duration, 6) + " Second" if mqtt_duration is not None else "—"),
            "",
            "STATUS : THROUGHPUT TIDAK DAPAT DIHITUNG",
            "Alasan : " + alasan,
            "         Angka tidak dikarang agar tidak menyesatkan laporan.",
        ]
        ringkas.append("STATUS : THROUGHPUT TIDAK DAPAT DIHITUNG")
        return detail, ringkas

    bits = int(mqtt_bytes or 0) * 8
    kbps = bps / 1000.0

    detail += [
        f"Sumber Throughput: {filter_text}",
        lbl_paket.ljust(17) + ": " + _fmt_int(tp.get("mqtt_packets", 0)) + " paket",
        lbl_byte.ljust(17) + ": " + _fmt_bytes(mqtt_bytes or 0),
        "Konversi byte    : 1 Byte = 8 bit",
        lbl_dur.ljust(17) + ": " + _f(mqtt_duration, 6) + " Second",
        "",
        "Rumus:",
        judul_rumus,
        "",
        "Perhitungan:",
        _INDENT + "= (" + _fmt_bytes(mqtt_bytes or 0).replace(" Byte", "") + " x 8) / "
        + _f(mqtt_duration, 6),
        _INDENT + "= " + _fmt_int(bits) + " bit / " + _f(mqtt_duration, 6),
        _INDENT + "= " + _f(bps, 3) + " bps",
        _INDENT + "= " + _f(kbps, 3) + " Kbps",
        "",
        "HASIL THROUGHPUT : " + _f(bps, 3) + " bps = " + _f(kbps, 3) + " Kbps",
    ]
    ringkas.append("HASIL THROUGHPUT : " + _f(bps, 3) + " bps = " + _f(kbps, 3) + " Kbps")

    if tp.get("pct") is not None and tp.get("capacity_bps"):
        cap = tp["capacity_bps"]
        detail += [
            "",
            "Persentase terhadap kapasitas link (Persamaan 2, Saskara et al. 2024,",
            "hlm. 54 — sama dengan hasil aplikasi; satuan disamakan dulu):",
            _INDENT + "= (" + _f(bps, 3) + " / " + _fmt_int(cap) + ") x 100%",
            _INDENT + "= " + _f(tp["pct"], 3) + " %",
        ]

    detail += [
        "",
        "Catatan: Total Byte memakai UKURAN FRAME paket (konsisten statistik",
        "Wireshark), durasi = selisih timestamp paket pertama dan paket terakhir",
        f"pada sumber throughput '{filter_text}'. Hasil ini identik dengan nilai",
        "Throughput pada Dashboard Hasil, Detail Perhitungan, PDF, dan CSV.",
    ]
    return detail, ringkas


# ---------------------------------------------------------------------------
# [2] PACKET LOSS
# ---------------------------------------------------------------------------
def _bagian_loss(metrics):
    lo = metrics["loss"]
    detail, ringkas = [], []
    detail.append("[2] PACKET LOSS")
    ringkas.append("[2] PACKET LOSS")

    mode = lo.get("mode")

    if mode == "manual" and lo.get("pct") is not None:
        sent, received, lost, pct = lo["sent"], lo["received"], lo["lost"], lo["pct"]
        detail += [
            "Paket Dikirim    : " + _fmt_int(sent) + " paket",
            "Paket Diterima   : " + _fmt_int(received) + " paket",
            "Paket Hilang     : " + _fmt_int(lost) + " paket",
            "",
            "Rumus:",
            "Packet Loss (%) = ((Paket Dikirim - Paket Diterima) / Paket Dikirim) x 100%",
            "",
            "Perhitungan:",
            _INDENT + "= ((" + _fmt_int(sent) + " - " + _fmt_int(received) + ") / "
            + _fmt_int(sent) + ") x 100%",
            _INDENT + "= (" + _fmt_int(lost) + " / " + _fmt_int(sent) + ") x 100%",
            _INDENT + "= " + _f(pct, 4) + " %",
            "",
            "HASIL PACKET LOSS : " + _f(pct, 4) + " %",
            "",
            "Catatan: dihitung dari data pengirim vs penerima yang benar-benar",
            "tersedia (input manual pengguna pada halaman Analisis QoS).",
        ]
        ringkas.append("HASIL PACKET LOSS : " + _f(pct, 4) + " %")
        return detail, ringkas

    if mode == "manual" and lo.get("pct") is None:
        # Input manual ada tetapi tidak konsisten (diterima > dikirim).
        detail += [
            "Paket Dikirim    : " + _fmt_int(lo.get("sent")),
            "Paket Diterima   : " + _fmt_int(lo.get("received")),
            "Paket Hilang     : " + _fmt_int(lo.get("lost")) + " (diterima > dikirim)",
            "",
            "Rumus:",
            "Packet Loss (%) = ((Paket Dikirim - Paket Diterima) / Paket Dikirim) x 100%",
            "",
            "STATUS : PACKET LOSS TIDAK DAPAT DIHITUNG SECARA VALID",
            "Alasan : Data tidak konsisten — jumlah paket diterima lebih banyak",
            "         daripada paket dikirim (mungkin mencakup paket ACK/ulang).",
            "         Aplikasi tidak menghitung nilai yang menghasilkan angka palsu.",
        ]
        ringkas.append("STATUS : PACKET LOSS TIDAK DAPAT DIHITUNG SECARA VALID "
                       "(data tidak konsisten)")
        return detail, ringkas

    # Mode indikator / tidak_tersedia / manual_tidak_valid:
    # data pengirim-penerima tidak tersedia -> jujur, tidak mengarang.
    detail += [
        "Paket Dikirim    : TIDAK TERSEDIA",
        "Paket Diterima   : TIDAK TERSEDIA",
        "Paket Hilang     : TIDAK TERSEDIA",
        "",
        "Rumus (acuan):",
        "Packet Loss (%) = ((Paket Dikirim - Paket Diterima) / Paket Dikirim) x 100%",
        "",
        "STATUS : PACKET LOSS TIDAK DAPAT DIHITUNG SECARA VALID",
        "Alasan :",
        "- File capture hanya melihat SATU titik pengukuran, sehingga jumlah",
        "  paket dikirim dan paket diterima secara end-to-end tidak tersedia",
        "  di dalam file.",
        "- Jumlah paket yang terlihat di capture TIDAK boleh disamakan dengan",
        "  jumlah paket yang hilang secara end-to-end.",
        "- Indikator Wireshark pada file ini: "
        + _fmt_int(lo.get("lost_indicators", 0)) + " lost segment, "
        + _fmt_int(lo.get("retransmissions", 0)) + " retransmission, "
        + _fmt_int(lo.get("duplicate_acks", 0)) + " duplicate ACK. Angka ini",
        "  hanya indikator dari satu titik capture dan SENGAJA TIDAK dipakai",
        "  sebagai hasil rumus ((Dikirim - Diterima) / Dikirim) agar data tidak",
        "  dikarang.",
        "- Bila jumlah paket dikirim & diterima diketahui (mis. dari log",
        "  pengirim dan penerima), isi input manual packet loss pada halaman",
        "  Analisis QoS, lalu analisis ulang — hasil akan tampil di sini.",
    ]
    ringkas.append("STATUS : PACKET LOSS TIDAK DAPAT DIHITUNG SECARA VALID "
                   "(data pengirim-penerima tidak tersedia — gunakan input manual bila "
                   "angkanya diketahui)")
    return detail, ringkas


# ---------------------------------------------------------------------------
# [3] DELAY (inter-arrival time)
# ---------------------------------------------------------------------------
def _bagian_delay(metrics, rows):
    de = metrics["delay"]
    detail, ringkas = [], []
    detail.append("[3] DELAY (RATA-RATA JEDA ANTAR PAKET)")
    ringkas.append("[3] DELAY (RATA-RATA JEDA ANTAR PAKET)")

    avg = de.get("avg_ms")
    if avg is None:
        detail += [
            "STATUS : DELAY TIDAK DAPAT DIHITUNG",
            "Alasan : Diperlukan minimal 2 paket bertimestamp pada capture. File",
            "         ini memiliki " + _fmt_int(metrics.get("packets_timed", 0))
            + " paket bertimestamp.",
            "         Aplikasi tidak mengarang data.",
        ]
        ringkas.append("STATUS : DELAY TIDAK DAPAT DIHITUNG "
                       "(diperlukan minimal 2 paket bertimestamp)")
        return detail, ringkas

    n = de["n"]
    total_ms = de["sum_ms"]

    detail.append("Rumus (V15 — alur file referensi 1552(2).csv):")
    detail.append("  Delay = (Time 2 - Time 1) x 1000")
    detail.append("  Time 2 = waktu kedatangan paket BERIKUTNYA (paket N+1)")
    detail.append("  Time 1 = waktu kedatangan paket SEBELUMNYA (paket N)")
    detail.append("  Hasil dikonversi ke milidetik (ms).")
    detail.append("")
    detail.append("Contoh perhitungan pertama (dari data file ini):")

    contoh = []
    for i in range(len(rows)):
        if rows[i].get("delay_ms") is not None:
            contoh.append(i)
            if len(contoh) == 3:
                break
    for i in contoh:
        t_now, t_next = rows[i]["time_s"], rows[i + 1]["time_s"]
        d = rows[i]["delay_ms"]
        detail.append(
            "  Paket #" + str(rows[i]["no"]) + " -> #" + str(rows[i + 1]["no"]) + " : ("
            + _f(t_next, 7) + " - " + _f(t_now, 7) + ") x 1000 = " + _f(d, 4) + " ms")
    if len(contoh) < 3:
        detail.append("  (menampilkan seluruh interval yang tersedia: "
                      + _fmt_int(len(contoh)) + ")")

    detail += [
        "",
        "Jumlah Sampel Valid : " + _fmt_int(n) + " delay",
        "Total Delay         : " + _f(total_ms, 4) + " ms",
        "",
        "Rumus:",
        "Average Delay = Total Delay / Jumlah sampel Delay valid",
        "",
        "Perhitungan:",
        _INDENT + "= " + _f(total_ms, 4) + " / " + _fmt_int(n),
        _INDENT + "= " + _f(avg, 4) + " ms",
        "",
        "HASIL DELAY (INTER-ARRIVAL TIME) : " + _f(avg, 4) + " ms",
        "",
        "CATATAN PENTING:",
        "- Delay di sini adalah rata-rata JEDA KEDATANGAN ANTAR PAKET BERURUTAN",
        "  (inter-arrival time) dari satu sisi capture, BUKAN one-way network",
        "  latency end-to-end. Aplikasi tidak memiliki data latency terpisah.",
        "- Baris pertama memiliki delay (paket #1 -> #2); baris TERAKHIR tidak",
        "  memiliki paket berikutnya sehingga kolom delay-nya kosong (tidak",
        "  diisi angka palsu). Jumlah sampel = jumlah paket - 1.",
        "- Tabel per baris (Time, time 2, time 1, delay, delay 1, delay 2,",
        "  jitter) tersedia di Detail Perhitungan dan Download CSV Hasil QoS.",
        "- Hasil ini sama dengan nilai \"Delay rata-rata\" pada hasil QoS aplikasi.",
    ]
    ringkas.append("HASIL DELAY (INTER-ARRIVAL TIME) : " + _f(avg, 4) + " ms")
    return detail, ringkas


# ---------------------------------------------------------------------------
# [4] JITTER
# ---------------------------------------------------------------------------
def _bagian_jitter(metrics, rows):
    ji = metrics["jitter"]
    detail, ringkas = [], []
    detail.append("[4] JITTER")
    ringkas.append("[4] JITTER")

    avg = ji.get("avg_ms")
    if avg is None:
        detail += [
            "STATUS : JITTER TIDAK DAPAT DIHITUNG",
            "Alasan : Diperlukan minimal 3 paket bertimestamp (dua nilai delay",
            "         berturut-turut). File ini memiliki "
            + _fmt_int(metrics.get("packets_timed", 0)) + " paket bertimestamp.",
            "         Aplikasi tidak mengarang data.",
        ]
        ringkas.append("STATUS : JITTER TIDAK DAPAT DIHITUNG "
                       "(diperlukan minimal 3 paket bertimestamp)")
        return detail, ringkas

    n = ji["n"]
    total_ms = ji["sum_ms"]

    detail += [
        "Rumus (V15 — alur file referensi 1552(2).csv):",
        "  Jitter = ABS(Delay 2 - Delay 1)",
        "  Delay 2 = nilai Delay pada baris ini (Delay_N)",
        "  Delay 1 = nilai Delay pada baris sebelumnya (Delay_(N-1))",
        "  ABS = nilai mutlak (selisih selalu positif), dalam milidetik (ms).",
        "",
    ]

    # Contoh baris pertama yang memiliki jitter (jitter pertama = baris kedua).
    i0 = None
    for i in range(1, len(rows)):
        if rows[i].get("jitter_ms") is not None:
            i0 = i
            break
    if i0 is not None:
        d_prev, d_now = rows[i0 - 1]["delay_ms"], rows[i0]["delay_ms"]
        j = rows[i0]["jitter_ms"]
        detail += [
            "Contoh perhitungan baris pertama (paket #" + str(rows[i0]["no"]) + "):",
            _INDENT + "= ABS(" + _f(d_now, 4) + " - " + _f(d_prev, 4) + ") = ABS("
            + _f(d_now - d_prev, 4) + ") = " + _f(j, 4) + " ms",
            "",
        ]

    detail += [
        "Jumlah Sampel Valid : " + _fmt_int(n) + " jitter",
        "Total Jitter        : " + _f(total_ms, 4) + " ms",
        "",
        "Rumus:",
        "Average Jitter = Total Jitter / Jumlah sampel Jitter valid",
        "",
        "Perhitungan:",
        _INDENT + "= " + _f(total_ms, 4) + " / " + _fmt_int(n),
        _INDENT + "= " + _f(avg, 4) + " ms",
        "",
        "HASIL JITTER : " + _f(avg, 4) + " ms",
        "",
        "CATATAN:",
        "- Baris pertama tidak memiliki nilai Delay sebelumnya sehingga jitter-nya",
        "  kosong (ditampilkan '-', bukan angka buatan) — konsisten dengan alur",
        "  file referensi 1552(2).csv. Jumlah sampel Jitter = sampel Delay - 1.",
        "- Jitter dihitung sebagai variasi absolut jeda antar paket berurutan",
        "  (metode yang sama dengan hasil QoS), dalam milidetik (ms).",
    ]
    ringkas.append("HASIL JITTER : " + _f(avg, 4) + " ms")
    return detail, ringkas


# ---------------------------------------------------------------------------
# [1b] CONTOH PERHITUNGAN THROUGHPUT MQTT (BARU V14 — di bawah tabel hasil)
# ---------------------------------------------------------------------------
def contoh_throughput_block(metrics, filename):
    """Blok "Contoh Perhitungan Throughput File <nama>" (format V14, dipertahankan
    pada V15 dengan sumber data 2 opsi).

    Tampil DI BAWAH TABEL HASIL (Dashboard Hasil dan PDF). Seluruh angka
    berasal dari hasil analisis file aktif — format angka Indonesia (titik
    ribuan, koma desimal). Bila throughput tidak dapat dihitung, blok memuat
    status jujur beserta alasannya.

    Return dict: {ok, judul, lines (list teks), bps}.
    """
    tp = (metrics or {}).get("throughput") or {}
    mq = (metrics or {}).get("mqtt") or {}
    mode = tp.get("mode") or mq.get("mode") or "mqtt"
    filter_text = mq.get("filter") or tp.get("filter") or "mqtt"
    nama = str(filename or "file")
    if "." in nama:
        nama_pendek = nama.rsplit(".", 1)[0]
    else:
        nama_pendek = nama
    judul = (f"Contoh Perhitungan Throughput File {nama_pendek}"
             if mode == "all" else
             f"Contoh Perhitungan Throughput MQTT File {nama_pendek}")
    bps = tp.get("bps")
    mqtt_bytes = tp.get("mqtt_bytes") or mq.get("bytes") or 0
    durasi = tp.get("mqtt_duration_s") if tp.get("mqtt_duration_s") is not None \
        else mq.get("duration_s")
    nama_data = "Total Byte Semua Paket" if mode == "all" else "Total Byte MQTT"
    lines = []

    if bps is None:
        if tp.get("mqtt_packets", 0) == 0 and (mqtt_bytes or 0) == 0:
            alasan = ("Tidak ada paket yang dapat dipakai dari sumber data throughput "
                      "yang dipilih pada file ini.")
        elif durasi is None or durasi <= 0:
            alasan = ("Durasi pengamatan 0 detik (semua paket bertimestamp "
                      "sama) — pembagian dengan nol tidak mungkin.")
        else:
            alasan = "Total byte atau durasi pengamatan tidak valid."
        lines += [
            "Rumus:",
            "Throughput = (Total Byte × 8) / Durasi",
            "",
            "Diketahui:",
            f"- {nama_data} = {_fmt_bytes(mqtt_bytes or 0)}",
            f"- Durasi = {_f(durasi, 3) if durasi is not None else '—'} detik",
            "",
            "STATUS : THROUGHPUT TIDAK DAPAT DIHITUNG",
            f"Alasan : {alasan}",
            "         Angka tidak dikarang agar tidak menyesatkan laporan.",
        ]
        return {"ok": False, "judul": judul, "lines": lines, "bps": None}

    bits = int(mqtt_bytes or 0) * 8
    bps_str = _f(bps, 2)
    bulat = _f(round(bps), 0)
    dur_str = _f(durasi, 3)
    # V17 — baris Hasil: bps + konversi Kbps/Mbps bila sesuai (nilai aktual,
    # bukan angka contoh).
    hasil_parts = [f"≈ {bulat} bps"]
    if bps >= 1_000:
        hasil_parts.append(f"= {_f(bps / 1_000.0, 3)} Kbps")
    if bps >= 1_000_000:
        hasil_parts.append(f"= {_f(bps / 1_000_000.0, 3)} Mbps")
    lines = [
        "Rumus:",
        "Throughput = (Total Byte × 8) / Durasi",
        "",
        "Diketahui:",
        f"- {nama_data} = {_fmt_bytes(mqtt_bytes or 0)}",
        f"- Durasi = {dur_str} detik",
        "",
        "Substitusi:",
        f"Throughput = ({_fmt_bytes(mqtt_bytes or 0).replace(' Byte', '')} × 8) / {dur_str}",
        "",
        f"           = {_fmt_int(bits)} / {dur_str}",
        "",
        f"           = {bps_str} bps",
        "",
        "Hasil:",
        "           " + " ".join(hasil_parts),
        "",
        f"Angka dihitung dari file {nama} (sumber throughput: '{filter_text}';",
        "ukuran frame, konsisten statistik Wireshark). Nilai yang sama tampil",
        "pada Dashboard Hasil, Detail Perhitungan, Grafik, Tabel, PDF,",
        "dan CSV.",
    ]
    return {"ok": True, "judul": judul, "lines": lines, "bps": bps}


# ---------------------------------------------------------------------------
# Perakit utama
# ---------------------------------------------------------------------------
def build_manual_calc(rows, metrics, meta, filename, filesize_human, analysis_time):
    """
    Bangun seluruh teks Contoh Perhitungan Manual dari hasil analisis aktif.

    rows/metrics : hasil qos_engine.analyze() yang tersimpan pada sesi
    meta         : metadata pembacaan file (label format)
    filename / filesize_human / analysis_time : keterangan sumber data

    Return dict: bagian (detail+ringkas per parameter), teks gabungan
    mode detail & ringkas, dan catatan tampilan untuk UI.
    """
    if metrics is None:
        return None

    det_tp, rng_tp = _bagian_throughput(metrics)
    det_lo, rng_lo = _bagian_loss(metrics)
    det_de, rng_de = _bagian_delay(metrics, rows)
    det_ji, rng_ji = _bagian_jitter(metrics, rows)

    sumber = _sumber_lines(metrics, meta or {}, filename, filesize_human, analysis_time)

    def _gabung(bagian_list, ringkas_mode=False):
        out = list(_header())
        if not ringkas_mode:
            out += [""]
            out += sumber
        for i, b in enumerate(bagian_list):
            out += [""]
            if i:
                out += [_SEP_BAGIAN, ""]
            out += b
        out += ["", _SEP_TEBAL, "END OF MANUAL CALCULATION"]
        return "\n".join(out)

    detail_semua = _gabung([det_tp, det_lo, det_de, det_ji], ringkas_mode=False)
    ringkas_semua = _gabung([rng_tp, rng_lo, rng_de, rng_ji], ringkas_mode=True)

    lo = metrics["loss"]
    catatan = [
        "Sumber data: file " + (filename or "-") + " — seluruh angka dihitung dari hasil "
        "analisis yang sedang aktif, bukan angka contoh.",
        "Delay & jitter dihitung dari timestamp asli (inter-arrival time satu sisi "
        "capture), bukan one-way network latency end-to-end.",
        "Tombol Salin menghasilkan teks polos yang siap ditempel ke Notepad atau "
        "dokumen laporan.",
    ]
    if lo.get("mode") != "manual":
        catatan.append(
            "Packet loss tidak dapat dihitung secara valid dari file ini karena data "
            "paket dikirim/diterima tidak tersedia. Gunakan input manual packet loss "
            "pada halaman Analisis QoS bila angkanya diketahui (lihat bagian [2]).")

    return {
        "ok": True,
        "file": filename,
        "bagian": {
            "throughput": {"judul": "Throughput", "detail": "\n".join(det_tp),
                           "ringkas": "\n".join(rng_tp)},
            "loss": {"judul": "Packet Loss", "detail": "\n".join(det_lo),
                     "ringkas": "\n".join(rng_lo)},
            "delay": {"judul": "Delay", "detail": "\n".join(det_de),
                      "ringkas": "\n".join(rng_de)},
            "jitter": {"judul": "Jitter", "detail": "\n".join(det_ji),
                       "ringkas": "\n".join(rng_ji)},
        },
        "detail_semua": detail_semua,
        "ringkas_semua": ringkas_semua,
        "catatan": catatan,
    }
