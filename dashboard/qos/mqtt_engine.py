# -*- coding: utf-8 -*-
"""
mqtt_engine.py — Pengujian MQTT QoS 0 & QoS 1 untuk MINT QoS Analyzer (sejak V7, dipertahankan s/d V11)
========================================================================
Developed by Steven Chandra Wijaya — MINT Dashboard + QoS Web Analyzer

Fitur ini menguji dan membandingkan performa pengiriman pesan MQTT dengan
QoS 0 dan QoS 1 berdasarkan data pengujian yang dibawa pengguna (log
publisher, log subscriber, CSV, atau capture PCAP/PCAPNG Wireshark).

Dasar teori & metode — jurnal acuan utama:
  Akbar, R. M. R., Arif, T. Y., & Irhamsyah, M. (2023). "Analisis Performansi
  Protokol MQTT Pada Sistem Pemantauan Kualitas Udara Ruangan Berbasis IoT."
  KITEKTRO: Jurnal Komputer, Informasi Teknologi, dan Elektro, Vol. 8 No. 3,
  hlm. 102–109. PDF tersimpan lokal di static/referensi/.
  * QoS 0 (At Most Once / "fire and forget") — hlm. 103: publisher tidak
    menunggu acknowledgement, tidak menyimpan dan mengirim ulang pesan,
    sehingga pesan dapat tidak sampai ke penerima.
  * QoS 1 (At Least Once) — hlm. 103: melibatkan acknowledgement (PUBACK)
    dan mekanisme pengiriman ulang; pengirim menyimpan PUBLISH sampai
    PUBACK diterima; Packet ID dipakai mencocokkan PUBLISH–PUBACK.
  * Throughput MQTT = Bytes / Time span (diubah ke Kbps) — hlm. 106
    (Tabel III) dan metode pengukuran antar pesan publish (delay & jitter)
    — hlm. 107.

Prinsip kejujuran (wajib):
  * Jumlah PAKET TCP TIDAK disamakan dengan jumlah PESAN MQTT — keduanya
    dihitung dan ditampilkan terpisah.
  * PUBACK menandakan pesan diterima BROKER, bukan bukti aplikasi
    subscriber sudah menerima pesan — keduanya dilaporkan terpisah.
  * Aplikasi TIDAK PERNAH mengarang nilai: bila data tidak tersedia,
    parameter ditandai tidak tersedia beserta alasan + data yang dibutuhkan.
  * Indikator TCP (lost segment / retransmission) TIDAK dianggap bukti
    jumlah pesan MQTT yang hilang.
"""

import json
import re
import struct

from . import pcap_reader

# ---------------------------------------------------------------------------
# Konstanta MQTT (OASIS MQTT v3.1.1 / v5 — fixed header)
# ---------------------------------------------------------------------------
MQTT_PORTS = (1883, 8883)
MT_CONNECT, MT_CONNACK = 1, 2
MT_PUBLISH, MT_PUBACK = 3, 4
MT_PUBREC, MT_PUBREL, MT_PUBCOMP = 5, 6, 7
MT_SUBSCRIBE, MT_SUBACK = 8, 9
MT_PINGREQ, MT_PINGRESP, MT_DISCONNECT = 12, 13, 14
TYPE_NAME = {1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK", 5: "PUBREC",
             6: "PUBREL", 7: "PUBCOMP", 8: "SUBSCRIBE", 9: "SUBACK",
             10: "UNSUBSCRIBE", 11: "UNSUBACK", 12: "PINGREQ", 13: "PINGRESP",
             14: "DISCONNECT"}

MAX_MESSAGES = 200_000            # batas aman jumlah pesan per sisi
MAX_PUBLISH_SAMPLES = 50          # daftar seq hilang yang ditampilkan

REFERENSI_MQTT = (
    "Teori QoS 0 (At Most Once) dan QoS 1 (At Least Once, PUBACK) mengacu pada "
    "Akbar, Arif & Irhamsyah (2023), KITEKTRO Vol. 8 No. 3, hlm. 103. Metode "
    "throughput MQTT (Bytes / Time span → Kbps) mengacu pada Tabel III jurnal "
    "tersebut (hlm. 106), dan pengukuran delay antar pesan publish mengacu pada "
    "bagian Hasil Pengujian QoS Jaringan (hlm. 107). PDF jurnal tersimpan lokal "
    "dan dapat dibaca pada menu Referensi & Dasar Perhitungan QoS.")

RUMUS_MQTT = {
    "success": ("Tingkat Keberhasilan (%) = (Jumlah pesan unik diterima subscriber / "
                "Jumlah pesan dikirim publisher) × 100%"),
    "lost": "Jumlah pesan hilang = Jumlah pesan dikirim publisher − Jumlah pesan unik diterima subscriber",
    "dup": ("Jumlah duplikat = banyaknya penerimaan tambahan dengan identitas pesan "
            "(device, seq) yang sama lebih dari satu kali"),
    "throughput": "Throughput MQTT (Kbps) = (Total bytes pesan MQTT × 8) / Durasi capture (s) / 1000 "
                  "— metode Bytes / Time span, Tabel III Akbar et al. (2023), hlm. 106",
    "delay_publish": ("Delay antar publish (ms) = rata-rata selisih waktu antar pesan PUBLISH "
                      "berurutan — metode pengukuran antar pesan publish, Akbar et al. (2023), hlm. 107"),
    "delay_msg": ("Delay pesan (ms) = t(subscriber menerima) − t(publisher mengirim) untuk "
                  "pasangan pesan dengan identitas (device, seq) yang sama"),
}

# ---------------------------------------------------------------------------
# Utilitas
# ---------------------------------------------------------------------------
_ISO_RE = re.compile(
    r"(\d{4})[-/](\d{2})[-/](\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,6}))?")


def parse_ts(value):
    """Ubah berbagai format waktu menjadi epoch detik (float) atau None."""
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        v = float(value)
        # Deteksi milidetik (13 digit) → ubah ke detik
        return v / 1000.0 if v > 1e11 else v
    s = str(value).strip().strip('"')
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        pass
    if s.endswith("Z"):
        s = s[:-1]
    m = _ISO_RE.search(s)
    if not m:
        return None
    y, mo, d, h, mi, sec = (int(m.group(i)) for i in range(1, 7))
    frac = m.group(7) or "0"
    import calendar
    try:
        base = calendar.timegm((y, mo, d, h, mi, sec, 0, 0, 0))
    except Exception:
        return None
    return base + float("0." + frac) if frac != "0" else float(base)


def _json_get(d, *keys):
    for k in keys:
        if k in d and d[k] is not None:
            return d[k]
    return None


SEQ_RE = re.compile(r"\bseq(?:uence)?\s*[:=]?\s*(\d+)\b", re.IGNORECASE)
SEQ_HASH_RE = re.compile(r"#(\d+)\b")
DEV_RE = re.compile(r"\bdevice(?:_id)?\s*[:=]\s*\"?([\w.\-]+)\"?", re.IGNORECASE)
PUBACK_RE = re.compile(r"puback", re.IGNORECASE)


def _parse_log_line(line):
    """Pars satu baris log. Return dict (ts, device, seq, event, qos) atau None."""
    s = line.strip()
    if not s or s.startswith(("#", "//")):
        return None
    # 1) Baris JSON
    if s.startswith("{"):
        try:
            d = json.loads(s)
            if isinstance(d, dict):
                ev_raw = str(_json_get(d, "event", "direction", "type", "action") or "").lower()
                event = None
                if "puback" in ev_raw:
                    event = "puback"
                elif "pub" in ev_raw and "publish" not in ev_raw:
                    event = None
                elif "publish" in ev_raw or "send" in ev_raw or "kirim" in ev_raw:
                    event = "publish"
                elif "receive" in ev_raw or "recv" in ev_raw or "terima" in ev_raw or "deliver" in ev_raw:
                    event = "receive"
                ts = parse_ts(_json_get(d, "time", "timestamp", "ts", "waktu", "t"))
                dev = _json_get(d, "device", "device_id", "dev", "client")
                seq = _json_get(d, "seq", "sequence", "seq_num", "message_seq", "id")
                qos = _json_get(d, "qos")
                try:
                    seq = int(seq)
                except (TypeError, ValueError):
                    seq = None
                return {"ts": ts, "device": str(dev) if dev is not None else None,
                        "seq": seq, "event": event, "qos": qos, "raw": s[:200]}
        except ValueError:
            pass
    # 2) Baris teks (fallback)
    low = s.lower()
    event = "puback" if PUBACK_RE.search(low) else None
    seq = None
    m = SEQ_RE.search(s) or SEQ_HASH_RE.search(s)
    if m:
        seq = int(m.group(1))
    dev = None
    m = DEV_RE.search(s)
    if m:
        dev = m.group(1)
    ts = parse_ts(s.split()[0] if s.split() else None)
    if ts is None:
        m = _ISO_RE.search(s)
        if m:
            ts = parse_ts(m.group(0))
    return {"ts": ts, "device": dev, "seq": seq, "event": event, "qos": None, "raw": s[:200]}


def parse_log(raw, filename, role):
    """Pars log publisher / subscriber (txt, json lines, atau CSV uji).

    role: 'publisher' | 'subscriber' — menentukan event default bila baris
    tidak menyebut jenis kejadian. Return (messages, warnings).
    """
    warnings = []
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="replace")
    messages = []
    bad = 0

    def _event_of(v):
        v = str(v or "").lower()
        if "puback" in v:
            return "puback"
        if any(k in v for k in ("publish", "send", "kirim")):
            return "publish"
        if any(k in v for k in ("receive", "recv", "terima", "deliver")):
            return "receive"
        return None

    lines = text.splitlines()
    # ---- Jalur CSV uji: baris pertama = header (time, device, seq, event, ...) ----
    first = (lines[0].strip().lower() if lines else "")
    delim = ";" if first.count(";") > first.count(",") else ("\t" if "\t" in first else ",")
    header_hits = sum(1 for f in first.split(delim)
                      if f.strip().strip('"') in ("time", "timestamp", "ts", "waktu", "device",
                                                  "device_id", "seq", "sequence", "event", "qos"))
    if ("," in first or ";" in first or "\t" in first) and header_hits >= 2:
        import csv as _csv
        try:
            rows = list(_csv.reader(lines, delimiter=delim))
        except Exception:
            rows = None
        if rows and len(rows) >= 2:
            hdr = [h.strip().lower() for h in rows[0]]
            idx = {}
            for key, cands in (("ts", ("time", "timestamp", "ts", "waktu")),
                               ("device", ("device", "device_id", "dev")),
                               ("seq", ("seq", "sequence", "seq_num")),
                               ("event", ("event", "direction", "type", "jenis")),
                               ("qos", ("qos",))):
                for cand in cands:
                    if cand in hdr:
                        idx[key] = hdr.index(cand)
                        break
            for r in rows[1:]:
                if not any(x.strip() for x in r):
                    continue
                def _col(k):
                    i = idx.get(k)
                    return r[i] if i is not None and i < len(r) else None
                seq = None
                try:
                    seq = int(_col("seq"))
                except (TypeError, ValueError):
                    seq = None
                qos = _col("qos")
                try:
                    qos = int(qos) if qos not in (None, "") else None
                except ValueError:
                    qos = None
                rec = {"ts": parse_ts(_col("ts")), "device": (_col("device") or "").strip() or None,
                       "seq": seq, "event": _event_of(_col("event")), "qos": qos,
                       "raw": ",".join(r)[:200]}
                if rec["event"] is None:
                    rec["event"] = "publish" if role == "publisher" else "receive"
                messages.append(rec)
                if len(messages) >= MAX_MESSAGES:
                    warnings.append(f"Jumlah baris log mencapai batas {MAX_MESSAGES:,}; sisanya tidak dibaca.")
                    break
            if messages:
                return messages, warnings
            warnings.append(f"{filename}: header CSV dikenali tetapi tidak ada baris data yang valid.")

    # ---- Jalur per baris (JSON lines / teks) ----
    for i, line in enumerate(lines, 1):
        rec = _parse_log_line(line)
        if rec is None:
            if line.strip():
                bad += 1
            continue
        if rec["event"] is None:
            rec["event"] = "publish" if role == "publisher" else "receive"
        rec["line_no"] = i
        messages.append(rec)
        if len(messages) >= MAX_MESSAGES:
            warnings.append(f"Jumlah baris log mencapai batas {MAX_MESSAGES:,}; sisanya tidak dibaca.")
            break
    if not messages:
        warnings.append(f"{filename}: tidak ada baris log yang dapat dipahami. Format yang didukung: "
                        "JSON per baris {\"time\", \"device\", \"seq\"}, teks berisi device=.. seq=.. "
                        "dengan waktu, atau CSV dengan kolom time, device, seq, event.")
    elif bad:
        warnings.append(f"{filename}: {bad:,} baris dilewati karena tidak memuat device/seq yang dikenali.")
    return messages, warnings


# ---------------------------------------------------------------------------
# CSV paket Wireshark → statistik paket TCP / MQTT (TIDAK disamakan)
# ---------------------------------------------------------------------------
def parse_packet_csv(raw, filename):
    """Baca CSV paket Wireshark dan hitung statistik TCP/MQTT dari kolom Info."""
    warnings = []
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="replace")

    # Parser CSV paket milik pcap_reader (varian kolom Wireshark)
    try:
        rows, meta = pcap_reader.read_csv(raw)
    except Exception:
        rows, meta = [], {}
    tcp = mqtt = publish = puback = 0
    mqtt_bytes = 0
    first_ts = last_ts = None
    for r in rows:
        proto = str(r.get("protocol") or "").upper()
        info = str(r.get("info") or "")
        low = info.lower()
        if proto.startswith("TCP") or proto.startswith("MQTT"):
            tcp += 1
        if "MQTT" in proto:
            mqtt += 1
            mqtt_bytes += int(r.get("length") or 0)
            if low.startswith("publish") or "publish" in low[:20]:
                publish += 1
            if "pub ack" in low or "puback" in low:
                puback += 1
        ts = r.get("epoch")
        if ts is not None:
            first_ts = ts if first_ts is None else min(first_ts, ts)
            last_ts = ts if last_ts is None else max(last_ts, ts)
    if not rows:
        warnings.append(f"{filename}: CSV tidak dapat dibaca sebagai data paket Wireshark.")
        return None, warnings
    duration = (last_ts - first_ts) if (first_ts is not None and last_ts is not None) else None
    return {
        "basis": "csv-paket",
        "tcp_packets": tcp, "mqtt_packets": mqtt, "publish_count": publish,
        "puback_count": puback, "mqtt_bytes": mqtt_bytes, "duration_s": duration,
        "publish_ts": [], "puback_info": [],
        "note": "CSV paket Wireshark tidak menyertakan payload pesan MQTT, sehingga "
                "identitas pesan (device, seq) tidak dapat dibaca dari file ini. "
                "Statistik di bawah adalah statistik PAKET, bukan PESAN.",
    }, warnings


# ---------------------------------------------------------------------------
# Ekstraksi frame TCP dari PCAP / PCAPNG (untuk pesan MQTT)
# ---------------------------------------------------------------------------
def _link_offset(pkt, linktype):
    """Return (ethertype, offset) serupa pcap_reader._parse_link_layer."""
    if linktype == 1 and len(pkt) >= 14:
        et = struct.unpack("!H", pkt[12:14])[0]
        off = 14
        while et in (0x8100, 0x88A8, 0x9100) and len(pkt) >= off + 4:
            et = struct.unpack("!H", pkt[off + 2:off + 4])[0]
            off += 4
        return et, off
    if linktype in (101, 12, 14, 228, 229) and len(pkt) >= 1:
        v = pkt[0] >> 4
        return (0x0800 if v == 4 else (0x86DD if v == 6 else None)), 0
    if linktype == 0 and len(pkt) >= 4:
        v = pkt[4] >> 4
        return (0x0800 if v == 4 else (0x86DD if v == 6 else None)), 4
    if linktype == 113 and len(pkt) >= 16:
        return struct.unpack("!H", pkt[14:16])[0], 16
    if linktype == 276 and len(pkt) >= 20:
        return struct.unpack("!H", pkt[14:16])[0], 20
    if len(pkt) >= 16 and pkt[12:14] in (b"\x08\x00", b"\x86\xdd", b"\x08\x06"):
        return struct.unpack("!H", pkt[12:14])[0], 14
    return None, 0


def _tcp_from_frame(data, linktype, epoch):
    """Pars satu frame → dict TCP (atau None bila bukan IPv4/6-TCP)."""
    et, off = _link_offset(data, linktype)
    if et == 0x0800 and len(data) >= off + 20 and (data[off] >> 4) == 4:
        ihl = (data[off] & 0x0F) * 4
        if ihl < 20 or len(data) < off + ihl:
            return None
        frag = struct.unpack("!H", data[off + 6:off + 8])[0] & 0x1FFF
        if frag != 0:
            return None
        src = pcap_reader._ip_text(data[off + 12:off + 16])
        dst = pcap_reader._ip_text(data[off + 16:off + 20])
        payload = data[off + ihl:]
        if len(payload) < 20 or data[off + 9] != 6:      # proto TCP di header IPv4
            return None
        sport, dport = struct.unpack("!HH", payload[:4])
        doff = (payload[12] >> 4) * 4
        if doff < 20 or len(payload) < doff:
            return None
        seq = struct.unpack("!I", payload[4:8])[0]
        flags = payload[13]
        return {"epoch": epoch, "src": src, "dst": dst, "sport": sport,
                "dport": dport, "seq": seq, "flags": flags,
                "payload": payload[doff:], "tcp_len": max(0, len(payload) - doff),
                "frame_len": len(data)}
    if et == 0x86DD and len(data) >= off + 40 and (data[off] >> 4) == 6:
        src = pcap_reader._ip6_text(data[off + 8:off + 24])
        dst = pcap_reader._ip6_text(data[off + 24:off + 40])
        payload = data[off + 40:]
        if len(payload) < 48 or data[off + 6] != 6:      # next-header TCP di header IPv6
            return None
        sport, dport = struct.unpack("!HH", payload[:4])
        doff = (payload[12] >> 4) * 4
        if doff < 20:
            return None
        seq = struct.unpack("!I", payload[4:8])[0]
        return {"epoch": epoch, "src": src, "dst": dst, "sport": sport,
                "dport": dport, "seq": seq, "flags": payload[13],
                "payload": payload[doff:], "tcp_len": max(0, len(payload) - doff),
                "frame_len": len(data)}
    return None


def extract_tcp_frames(raw, filename):
    """Bongkar PCAP/PCAPNG menjadi daftar frame TCP (dengan payload).

    Dipakai khusus fitur MQTT; QoS umum tetap memakai pcap_reader.
    Return (frames, meta, warnings) atau (None, None, warnings) bila bukan PCAP.
    """
    warnings = []
    kind = pcap_reader.sniff_format(raw)
    frames = []
    tcp_total = 0

    def add_frame(data, epoch, linktype):
        nonlocal tcp_total
        f = _tcp_from_frame(data, linktype, epoch)
        if f:
            frames.append(f)
            tcp_total += 1

    if kind == "pcap":
        endian, scale = pcap_reader.PCAP_MAGICS.get(raw[:4], (None, None))
        if endian is None:
            return None, None, ["Signature PCAP tidak dikenal."]
        linktype = struct.unpack(endian + "I", raw[20:24])[0]
        pos, n = 24, 0
        while pos + 16 <= len(raw):
            ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", raw[pos:pos + 16])
            pos += 16
            if incl_len == 0 or pos + incl_len > len(raw):
                break
            if incl_len > pcap_reader.MAX_RECORD_BYTES:
                break
            data = raw[pos:pos + incl_len]
            pos += incl_len
            epoch = ts_sec + ts_frac / scale
            add_frame(data, epoch, linktype)
            n += 1
            if n >= pcap_reader.MAX_PACKETS:
                warnings.append("Batas maksimum paket tercapai.")
                break
    elif kind == "pcapng":
        interfaces = []
        pos, n, endian = 0, 0, "<"
        while pos + 12 <= len(raw):
            btype, blen = struct.unpack("<II", raw[pos:pos + 8])
            if btype == 0x0A0D0D0A:
                bom = raw[pos + 8:pos + 12]
                endian = ">" if bom == b"\x1a\x2b\x3c\x4d" else "<"
                btype, blen = struct.unpack(endian + "II", raw[pos:pos + 8])
            if blen < 12 or pos + blen > len(raw):
                break
            body = raw[pos + 8:pos + blen - 4]
            try:
                if btype == 0x00000001 and len(body) >= 8:
                    lt, _r, _s = struct.unpack(endian + "HHI", body[:8])
                    opts = pcap_reader._parse_options(body, 8, endian)
                    tsres = pcap_reader._tsresol_to_float(opts[9][0]) if 9 in opts and opts[9] else 1e-6
                    interfaces.append({"linktype": lt, "tsresol": tsres})
                elif btype == 0x00000006 and len(body) >= 20:
                    iface, ts_hi, ts_lo, caplen, orig_len = struct.unpack(endian + "IIIII", body[:20])
                    info = interfaces[iface] if 0 <= iface < len(interfaces) else {"linktype": 1, "tsresol": 1e-6}
                    data = body[20:20 + caplen]
                    epoch = ((ts_hi << 32) | ts_lo) * info["tsresol"]
                    add_frame(data, epoch, info["linktype"])
                    n += 1
                    if n >= pcap_reader.MAX_PACKETS:
                        break
            except Exception:
                pass
            pos += blen
    else:
        return None, None, warnings

    if not frames:
        return [], {"tcp_total": 0}, (["Tidak ada frame TCP pada capture."] if kind in ("pcap", "pcapng") else warnings)
    return frames, {"tcp_total": tcp_total}, warnings


# ---------------------------------------------------------------------------
# Parser pesan MQTT dari byte stream (reassembly sederhana per arah flow)
# ---------------------------------------------------------------------------
def _varint(buf, pos):
    mul, val, n = 1, 0, 0
    while True:
        if pos + n >= len(buf) or n >= 4:
            return None, pos
        b = buf[pos + n]
        val += (b & 0x7F) * mul
        if not (b & 0x80):
            return val, pos + n + 1
        mul *= 128
        n += 1


def parse_mqtt_stream(buf):
    """Pars aliran byte MQTT menjadi daftar pesan (best effort)."""
    msgs = []
    pos = 0
    n = len(buf)
    while pos < n and len(msgs) < MAX_MESSAGES:
        try:
            b0 = buf[pos]
            mtype = (b0 >> 4) & 0x0F
            flags = b0 & 0x0F
            rl, hpos = _varint(buf, pos + 1)
            if rl is None or hpos + rl > n:
                break                      # data tidak lengkap / rusak → berhenti
            body = buf[hpos:hpos + rl]
            msg = {"type": mtype, "type_name": TYPE_NAME.get(mtype, f"Type {mtype}"),
                   "flags": flags, "qos": (flags >> 1) & 0x03, "dup": bool(flags & 0x08),
                   "retain": bool(flags & 0x01), "topic": None, "packet_id": None,
                   "payload": b"", "json": None, "device": None, "seq": None}
            if mtype == MT_PUBLISH:
                if len(body) >= 2:
                    tlen = struct.unpack("!H", body[:2])[0]
                    if 2 + tlen <= len(body):
                        msg["topic"] = body[2:2 + tlen].decode("utf-8", errors="replace")
                        rest = body[2 + tlen:]
                        if msg["qos"] > 0:
                            if len(rest) >= 2:
                                msg["packet_id"] = struct.unpack("!H", rest[:2])[0]
                                rest = rest[2:]
                        msg["payload"] = rest
                        try:
                            obj = json.loads(rest.decode("utf-8"))
                            if isinstance(obj, dict):
                                msg["json"] = obj
                                dev = _json_get(obj, "device", "device_id", "dev")
                                seq = _json_get(obj, "seq", "sequence", "seq_num", "message_seq")
                                msg["device"] = str(dev) if dev is not None else None
                                try:
                                    msg["seq"] = int(seq) if seq is not None else None
                                except (TypeError, ValueError):
                                    msg["seq"] = None
                        except (ValueError, UnicodeDecodeError):
                            pass
            elif mtype in (MT_PUBACK, MT_PUBREC, MT_PUBREL, MT_PUBCOMP):
                if len(body) >= 2:
                    msg["packet_id"] = struct.unpack("!H", body[:2])[0]
            msgs.append(msg)
            msg["_pos"] = pos
            pos = hpos + rl
        except Exception:
            break
    return msgs


def extract_mqtt_messages(frames):
    """Reassembly aliran TCP per flow → pesan MQTT + statistik.

    Return (messages, stats). messages: dict berisi pesan PUBLISH/PUBACK
    yang dilengkapi arah (src/dst). stats: hitungan paket TCP & MQTT.
    """
    flows = {}
    seen = {}
    tcp_total = len(frames)
    for f in frames:
        key = (f["src"], f["sport"], f["dst"], f["dport"])
        rev = (f["dst"], f["dport"], f["src"], f["sport"])
        if not f["payload"]:
            continue
        is_mqtt_port = f["sport"] in MQTT_PORTS or f["dport"] in MQTT_PORTS
        if not is_mqtt_port:
            # heuristik: byte pertama bertipe MQTT valid (1..14) & port lain
            if not (1 <= (f["payload"][0] >> 4) <= 14):
                continue
        seen_key = (key, f["seq"], len(f["payload"]))
        if seen_key in seen:
            continue                          # retransmisi identik → abaikan duplikat
        seen[seen_key] = True
        entry = flows.setdefault(key, [])
        entry.append(f)

    all_msgs = []
    for key, segs in flows.items():
        segs.sort(key=lambda s: (s["epoch"], s["seq"]))
        buf = bytearray()
        segmap = []                 # [(start, end, epoch)] per segmen dalam buffer
        covered = None
        for s in segs:
            seq, pl = s["seq"], s["payload"]
            start = len(buf)
            if covered is None:
                buf.extend(pl)
                covered = seq + len(pl)
            elif seq + len(pl) <= covered:
                continue                      # sudah tercakup
            elif seq <= covered:
                tail = pl[covered - seq:]
                buf.extend(tail)
                covered = seq + len(pl)
            else:
                buf.extend(pl)                # ada gap; best effort
                covered = seq + len(pl)
            if len(buf) > start:
                segmap.append((start, len(buf), s["epoch"]))
        import bisect
        starts = [sm[0] for sm in segmap]
        for m in parse_mqtt_stream(bytes(buf)):
            m["src"], m["dst"] = key[0], key[2]
            m["sport"], m["dport"] = key[1], key[3]
            # epoch pesan = epoch segmen yang memuat awal pesan
            idx = bisect.bisect_right(starts, min(m["_pos"], len(buf) - 1)) - 1 if segmap else 0
            idx = max(0, min(idx, len(segmap) - 1))
            m["epoch"] = segmap[idx][2] if segmap else None
            all_msgs.append(m)
    stats = {"tcp_packets": tcp_total, "mqtt_packets": len(all_msgs),
             "publish_count": sum(1 for m in all_msgs if m["type"] == MT_PUBLISH),
             "puback_count": sum(1 for m in all_msgs if m["type"] == MT_PUBACK)}
    return all_msgs, stats


# ---------------------------------------------------------------------------
# Analisis satu tingkat QoS
# ---------------------------------------------------------------------------
def _identity_key(m):
    return (m.get("device"), m.get("seq"))


def _identify_roles(cap_msgs):
    """Identifikasi broker dari capture: sumber PUBACK, atau endpoint port 1883.

    Return (broker_ip|None, keterangan, peringatan|None).
    """
    pubacks = [m for m in cap_msgs if m.get("type") == MT_PUBACK]
    if pubacks:
        broker = pubacks[0].get("src")
        others = {m.get("src") for m in pubacks}
        if len(others) == 1:
            return broker, f"broker {broker} (dikenali dari arah PUBACK)", None
        return None, None, ("PUBACK berasal dari beberapa alamat; broker tidak dapat "
                            "diidentifikasi dengan pasti dari capture ini.")
    for m in cap_msgs:
        if m.get("dport") in MQTT_PORTS:
            return m.get("dst"), f"broker {m.get('dst')} (dikenali dari port {m.get('dport')})", None
        if m.get("sport") in MQTT_PORTS:
            return m.get("src"), f"broker {m.get('src')} (dikenali dari port {m.get('sport')})", None
    return None, None, ("Broker tidak dapat diidentifikasi dari capture (tidak ada PUBACK "
                        "dan tidak ada port 1883/8883). Analisis pesan unik/hilang/duplikat "
                        "berbasis capture memerlukan informasi tersebut.")


def _interval_stats(ts_list):
    """Statistik selisih waktu antar kejadian berurutan (metode jurnal hlm. 107)."""
    ts = sorted(t for t in ts_list if t is not None)
    if len(ts) < 2:
        return None, None, None, 0
    deltas = [(ts[i] - ts[i - 1]) * 1000.0 for i in range(1, len(ts))]
    jitters = [abs(deltas[i] - deltas[i - 1]) for i in range(1, len(deltas))]
    avg = sum(deltas) / len(deltas)
    return avg, (sum(jitters) / len(jitters) if jitters else None), min(deltas), max(deltas)


def analyze_level(label, publisher_log, subscriber_log, capture):
    """Analisis satu tingkat QoS dari sumber data yang tersedia.

    publisher_log / subscriber_log : (filename, messages) atau None
    capture : dict hasil parse capture (pcap/csv) atau None
    Return dict ringkasan lengkap + langkah perhitungan + keterbatasan.
    """
    notes, limitations = [], []
    pub_msgs = publisher_log[1] if publisher_log else []
    sub_msgs = subscriber_log[1] if subscriber_log else []

    publishes_pub = [m for m in pub_msgs if m.get("event") == "publish" and m.get("seq") is not None]
    puback_events = [m for m in pub_msgs if m.get("event") == "puback"]
    receives = [m for m in sub_msgs if m.get("event") in ("receive", "publish") and m.get("seq") is not None]

    sent = len(publishes_pub)
    sent_keys = [_identity_key(m) for m in publishes_pub]
    unique_sent = len(set(sent_keys))
    received = len(receives)
    received_keys = [_identity_key(m) for m in receives]
    unique_received = len(set(received_keys))
    duplicates = received - unique_received
    sent_basis = "log" if pub_msgs else None
    recv_basis = "log" if sub_msgs else None

    # ---- Basis capture: analisis pesan langsung dari PCAP bila log tidak ada ----
    cap_pre = capture or {}
    cap_msgs = cap_pre.get("messages") or []
    cap_publishes = [m for m in cap_msgs if m.get("type") == MT_PUBLISH]
    cap_note = None
    if cap_publishes and not (pub_msgs or sub_msgs):
        broker, ket, warn = _identify_roles(cap_msgs)
        if warn:
            limitations.append(warn)
        if broker:
            sent_msgs_cap = [m for m in cap_publishes if m.get("dst") == broker]
            delivered_cap = [m for m in cap_publishes if m.get("src") == broker]
            if sent_msgs_cap:
                sent = len(sent_msgs_cap)
                sent_keys = [_identity_key(m) for m in sent_msgs_cap]
                unique_sent = len(set(sent_keys))
                sent_basis = "capture"
            if delivered_cap:
                received = len(delivered_cap)
                received_keys = [_identity_key(m) for m in delivered_cap]
                unique_received = len(set(received_keys))
                duplicates = received - unique_received
                recv_basis = "capture"
            cap_note = (f"Analisis pesan berbasis capture: PUBLISH menuju {ket.split(' ')[1] if ket else 'broker'} "
                        "dihitung sebagai pesan dikirim publisher; PUBLISH dari broker dihitung sebagai "
                        "pengiriman ke subscriber. Hasil bergantung pada titik capture.")
            limitations.append("Hasil berbasis capture bergantung pada titik capture: bila capture hanya "
                               "melihat satu arah, angka dikirim/diterima dapat tidak lengkap.")

    missing_keys = []
    if (sent_basis and recv_basis):
        sent_set = set(sent_keys)
        recv_set = set(received_keys)
        missing_keys = sorted([k for k in sent_set - recv_set if k[0] is not None or k[1] is not None],
                              key=lambda k: (str(k[0]), k[1] if k[1] is not None else -1))
        lost_by_unique = unique_sent - unique_received
    else:
        lost_by_unique = None

    lost = (sent - unique_received) if (sent_basis and recv_basis) else None
    success = (unique_received / sent * 100.0) if (sent and recv_basis) else None

    # ---- Capture (PCAP / PCAPNG / CSV paket) ----
    cap = cap_pre
    cap_stats = cap.get("stats") or {}
    puback_from_cap = cap_stats.get("puback_count")
    publish_ts = cap.get("publish_ts") or []

    # ts publish dari log bila ada; dari capture bila log kosong (metode jurnal hlm. 107)
    ts_publish_log = [m["ts"] for m in publishes_pub if m["ts"] is not None]
    if len(ts_publish_log) < 2 and cap_publishes:
        ts_publish_log = sorted({m["epoch"] for m in cap_publishes if m.get("epoch") is not None})
    ts_publish_all = ts_publish_log if len(ts_publish_log) >= 2 else publish_ts
    delay_pub_ms, jitter_pub_ms, dmin, dmax = _interval_stats(ts_publish_all)
    if delay_pub_ms is None:
        limitations.append("Delay antar publish belum dapat dihitung: butuh minimal 2 pesan PUBLISH "
                           "bertimestamp (dari log publisher atau capture).")

    # Delay pesan publisher → subscriber (butuh kedua log bertimestamp)
    # Hanya pengiriman PERTAMA per identitas yang dihitung; salinan duplikat
    # tidak diperhitungkan agar delay tidak terdistorsi.
    delay_msg_ms = None
    if pub_msgs and sub_msgs:
        pub_first = {}
        for m in publishes_pub:
            k = _identity_key(m)
            if m["ts"] is not None and (k not in pub_first or m["ts"] < pub_first[k]):
                pub_first[k] = m["ts"]
        dts = []
        seen_keys = set()
        for m in receives:
            k = _identity_key(m)
            if k in seen_keys:
                continue                       # salinan duplikat → lewati
            seen_keys.add(k)
            if k in pub_first and m["ts"] is not None:
                dts.append((m["ts"] - pub_first[k]) * 1000.0)
        if dts:
            delay_msg_ms = sum(dts) / len(dts)
        else:
            limitations.append("Delay pesan publisher→subscriber belum dapat dihitung: timestamp pada "
                               "log publisher dan subscriber tidak tersedia atau tidak cocok pasangannya.")

    # Throughput MQTT (dari capture paket)
    throughput_kbps = None
    if cap.get("mqtt_bytes") and cap.get("duration_s"):
        throughput_kbps = cap["mqtt_bytes"] * 8.0 / cap["duration_s"] / 1000.0
    elif not cap:
        limitations.append("Throughput MQTT membutuhkan capture paket (PCAP/PCAPNG/CSV paket).")

    has_identity = bool((sent_basis or recv_basis))
    if not pub_msgs and not cap_publishes:
        limitations.append("Jumlah pesan dikirim membutuhkan LOG PUBLISHER atau capture PCAP traffic MQTT "
                           "(dengan device & seq pada payload).")
    if not sub_msgs and not cap_publishes:
        limitations.append("Jumlah pesan diterima membutuhkan LOG SUBSCRIBER atau capture PCAP traffic MQTT "
                           "(dengan device & seq pada payload).")
    if sent_basis and recv_basis and unique_sent == 0:
        limitations.append("Identitas pesan (device, seq) tidak dikenali; pastikan payload/log memuat "
                           "\"device\" dan \"seq\" seperti contoh panduan pengujian.")
    if cap_note:
        notes.append(cap_note)

    puback_count = len(puback_events) if puback_events else puback_from_cap
    if puback_count is None:
        limitations.append("Jumlah PUBACK membutuhkan capture PCAP MQTT (paket PUBACK broker) atau log "
                           "publisher yang mencatat event PUBACK.")

    # ---- Langkah perhitungan (substitusi angka) ----
    steps = []
    if sent and recv_basis:
        src_label = "log publisher" if sent_basis == "log" else "capture (PUBLISH client→broker)"
        rcv_label = "log subscriber" if recv_basis == "log" else "capture (PUBLISH broker→subscriber)"
        steps.append({"label": "Tahap 1", "expr": f"Jumlah pesan dikirim publisher ({src_label})",
                      "result": f"{sent:,} pesan ({unique_sent:,} unik)"})
        steps.append({"label": "Tahap 2", "expr": f"Jumlah pesan unik diterima subscriber ({rcv_label})",
                      "result": f"{unique_received:,} dari {received:,} penerimaan"})
        steps.append({"label": "Tahap 3", "expr": RUMUS_MQTT["lost"],
                      "result": f"{sent:,} − {unique_received:,} = {lost:,} pesan"})
        steps.append({"label": "Tahap 4", "expr": RUMUS_MQTT["success"],
                      "result": f"({unique_received:,} / {sent:,}) × 100% = "
                                f"{success:.2f}%".replace(".", ",") if success is not None else "—"})
    if duplicates:
        steps.append({"label": "Duplikat", "expr": RUMUS_MQTT["dup"], "result": f"{duplicates:,} pesan"})
    if throughput_kbps is not None:
        steps.append({"label": "Throughput MQTT", "expr": RUMUS_MQTT["throughput"],
                      "result": f"({cap['mqtt_bytes']:,} × 8) / {cap['duration_s']:.3f} s / 1000 = "
                                f"{throughput_kbps:.2f} Kbps".replace(".", ",")})
    if delay_pub_ms is not None:
        steps.append({"label": "Delay antar publish", "expr": RUMUS_MQTT["delay_publish"],
                      "result": f"{delay_pub_ms:.3f} ms".replace(".", ",")})
    if delay_msg_ms is not None:
        steps.append({"label": "Delay pesan", "expr": RUMUS_MQTT["delay_msg"],
                      "result": f"{delay_msg_ms:.3f} ms".replace(".", ",")})

    basis = []
    if pub_msgs:
        basis.append(f"log publisher {publisher_log[0]} ({sent:,} entri)")
    if sub_msgs:
        basis.append(f"log subscriber {subscriber_log[0]} ({received:,} entri)")
    if cap:
        basis.append(f"capture {cap.get('filename')}")

    # ---- Sampel data mentah pesan (untuk export Excel/CSV) ----
    raw_messages = []
    for m in publishes_pub[:2000]:
        raw_messages.append({"sumber": "log publisher", "waktu": m.get("ts"),
                             "device": m.get("device"), "seq": m.get("seq"),
                             "jenis": "PUBLISH", "qos": m.get("qos"), "packet_id": None,
                             "topic": None})
    for m in receives[:2000]:
        raw_messages.append({"sumber": "log subscriber", "waktu": m.get("ts"),
                             "device": m.get("device"), "seq": m.get("seq"),
                             "jenis": "RECEIVE", "qos": None, "packet_id": None,
                             "topic": None})
    for m in (cap or {}).get("messages", [])[:2000]:
        if m["type"] in (MT_PUBLISH, MT_PUBACK):
            arah = ""
            if m["type"] == MT_PUBLISH:
                arah = " (client→broker)" if m.get("dport") in MQTT_PORTS else " (broker→subscriber)"
            raw_messages.append({"sumber": "capture" + arah, "waktu": m.get("epoch"),
                                 "device": m.get("device"), "seq": m.get("seq"),
                                 "jenis": m["type_name"], "qos": m.get("qos"),
                                 "packet_id": m.get("packet_id"), "topic": m.get("topic")})
    raw_messages.sort(key=lambda x: (x.get("waktu") is None, x.get("waktu") or 0))

    return {
        "label": label,
        "basis": basis,
        "sent": sent if sent_basis else None,
        "unique_sent": unique_sent if sent_basis else None,
        "received": received if recv_basis else None,
        "unique_received": unique_received if recv_basis else None,
        "sent_basis": sent_basis,
        "recv_basis": recv_basis,
        "lost": lost,
        "lost_by_unique": lost_by_unique,
        "duplicates": duplicates if recv_basis else None,
        "success_pct": round(success, 2) if success is not None else None,
        "puback_count": puback_count,
        "delay_publish_ms": delay_pub_ms,
        "jitter_publish_ms": jitter_pub_ms,
        "delay_publish_min_ms": dmin,
        "delay_publish_max_ms": dmax,
        "delay_message_ms": delay_msg_ms,
        "throughput_kbps": throughput_kbps,
        "tcp_packets": cap_stats.get("tcp_packets"),
        "mqtt_packets": cap_stats.get("mqtt_packets"),
        "publish_count_capture": cap_stats.get("publish_count"),
        "missing_keys": [{"device": k[0], "seq": k[1]} for k in missing_keys[:MAX_PUBLISH_SAMPLES]],
        "missing_count": len(missing_keys) if (sent_basis and recv_basis) else None,
        "steps": steps,
        "limitations": limitations,
        "notes": notes,
        "raw_messages": raw_messages,
        "rumus": RUMUS_MQTT,
        "referensi": REFERENSI_MQTT,
    }


def build_conclusion(s0, s1, q0, q1):
    """Kesimpulan HANYA dari data aktual + satu kalimat teori jurnal."""
    c = []
    if q0 and q0["label"] and (q0["sent"] is not None or q0["tcp_packets"] is not None):
        c.append(_level_sentence(q0))
    if q1 and (q1["sent"] is not None or q1["tcp_packets"] is not None):
        c.append(_level_sentence(q1))
    if q0 and q1 and q0["success_pct"] is not None and q1["success_pct"] is not None:
        better = "QoS 0" if q0["success_pct"] > q1["success_pct"] else (
            "QoS 1" if q1["success_pct"] > q0["success_pct"] else "kedua tingkat QoS setara")
        c.append(
            f"Perbandingan tingkat keberhasilan: QoS 0 {str(q0['success_pct']).replace('.', ',')}% vs "
            f"QoS 1 {str(q1['success_pct']).replace('.', ',')}% — berdasarkan data ini {better}.")
        if q0["duplicates"] is not None and q1["duplicates"] is not None:
            c.append(
                f"Pesan duplikat: QoS 0 {q0['duplicates']:,} vs QoS 1 {q1['duplicates']:,}. "
                "Pada QoS 0 pesan duplikat seharusnya tidak terjadi karena tidak ada pengiriman ulang "
                "pada level MQTT, sedangkan pada QoS 1 duplikasi dimungkinkan oleh mekanisme "
                "pengiriman ulang sebelum PUBACK diterima (Akbar et al., 2023, hlm. 103).")
        if q1["puback_count"] is not None and q1["sent"]:
            cov = q1["puback_count"] / q1["sent"] * 100.0
            c.append(
                f"PUBACK tercatat {q1['puback_count']:,} dari {q1['sent']:,} PUBLISH QoS 1 "
                f"({str(round(cov, 2)).replace('.', ',')}%). PUBACK menandakan pesan diterima broker, "
                "BUKAN bukti aplikasi subscriber menerima pesan; keduanya dilaporkan terpisah.")
    if not c:
        return ["Belum ada data pengujian yang dapat disimpulkan. Unggah log publisher, log subscriber, "
                "atau capture PCAP/PCAPNG/CSV hasil pengujian MQTT untuk menghasilkan kesimpulan "
                "berdasarkan data aktual."]
    c.append(REFERENSI_MQTT)
    return c


def _level_sentence(q):
    parts = [f"Ringkasan {q['label']}:"]
    if q["sent"] is not None:
        parts.append(f"{q['sent']:,} pesan dikirim publisher")
        if q["unique_received"] is not None:
            parts.append(f"{q['unique_received']:,} pesan unik diterima subscriber "
                         f"(tingkat keberhasilan {str(q['success_pct']).replace('.', ',')}%)")
        if q["lost"] is not None:
            parts.append(f"{q['lost']:,} pesan hilang")
        if q["duplicates"] is not None:
            parts.append(f"{q['duplicates']:,} duplikat")
    else:
        if q["tcp_packets"] is not None:
            parts.append(f"{q['tcp_packets']:,} paket TCP dan {q['mqtt_packets'] or 0:,} pesan MQTT "
                         "terdeteksi pada capture")
    if q["puback_count"] is not None:
        parts.append(f"{q['puback_count']:,} PUBACK")
    if q["delay_publish_ms"] is not None:
        parts.append(f"delay antar publish {str(round(q['delay_publish_ms'], 3)).replace('.', ',')} ms")
    if q["throughput_kbps"] is not None:
        parts.append(f"throughput MQTT {str(round(q['throughput_kbps'], 2)).replace('.', ',')} Kbps")
    return " · ".join(parts) + "."


# ---------------------------------------------------------------------------
# Orkestrasi: baca unggahan per tingkat QoS → analisis → perbandingan
# ---------------------------------------------------------------------------
def parse_capture(raw, filename):
    """Pars file capture untuk fitur MQTT (PCAP/PCAPNG → pesan MQTT; CSV → statistik).

    Return (cap_dict|None, warnings). cap_dict berbasis PESAN bila PCAP,
    berbasis PAKET bila CSV (payload MQTT tidak tersedia pada CSV).
    """
    warnings = []
    kind = pcap_reader.sniff_format(raw)
    if kind in ("pcap", "pcapng"):
        frames, meta, w = extract_tcp_frames(raw, filename)
        warnings.extend(w)
        msgs, stats = extract_mqtt_messages(frames)
        publishes = [m for m in msgs if m["type"] == MT_PUBLISH]
        pubacks = [m for m in msgs if m["type"] == MT_PUBACK]
        mqtt_bytes = sum(len(m["payload"]) for m in publishes)
        ts_list = sorted({round(m["epoch"], 6) for m in publishes if m.get("epoch") is not None})
        duration = (ts_list[-1] - ts_list[0]) if len(ts_list) >= 2 else None
        if duration is None:
            all_ts = sorted({f["epoch"] for f in frames})
            duration = (all_ts[-1] - all_ts[0]) if len(all_ts) >= 2 else None
        return {
            "basis": "pcap",
            "filename": filename,
            "messages": msgs,
            "publishes": publishes,
            "pubacks": pubacks,
            "publish_ts": ts_list,
            "stats": stats,
            "mqtt_bytes": mqtt_bytes,
            "duration_s": duration,
            "tcp_packets": stats.get("tcp_packets"),
            "note": None,
        }, warnings
    if kind == "csv":
        cap, w = parse_packet_csv(raw, filename)
        warnings.extend(w)
        if cap is not None:
            cap["filename"] = filename
        return cap, warnings
    return None, [f"{filename}: file capture tidak dikenali sebagai PCAP/PCAPNG/CSV paket."]


def _compare_rows(q0, q1):
    def f(v, suffix="", d=2):
        if v is None:
            return "—"
        if isinstance(v, float):
            return f"{v:.{d}f}".replace(".", ",") + suffix
        return f"{v:,}{suffix}"
    rows = [
        ("Pesan dikirim publisher", f(q0.get("sent")), f(q1.get("sent")),
         "Dari log publisher (jumlah percobaan PUBLISH)"),
        ("Pesan unik dikirim", f(q0.get("unique_sent")), f(q1.get("unique_sent")),
         "Identitas unik (device, seq) pada log publisher"),
        ("Pesan diterima subscriber", f(q0.get("received")), f(q1.get("received")),
         "Seluruh entri penerimaan pada log subscriber"),
        ("Pesan unik diterima", f(q0.get("unique_received")), f(q1.get("unique_received")),
         "Identitas unik (device, seq) yang diterima"),
        ("Pesan hilang", f(q0.get("lost")), f(q1.get("lost")),
         "Dikirim − unik diterima (rumus pengujian)"),
        ("Pesan duplikat", f(q0.get("duplicates")), f(q1.get("duplicates")),
         "Penerimaan tambahan dengan identitas sama"),
        ("Jumlah PUBACK", f(q0.get("puback_count")), f(q1.get("puback_count")),
         "QoS 0 tidak menggunakan PUBACK"),
        ("Tingkat keberhasilan (%)", f(q0.get("success_pct"), "%"), f(q1.get("success_pct"), "%"),
         "Unik diterima / dikirim × 100%"),
        ("Delay antar publish (ms)", f(q0.get("delay_publish_ms"), "", 3), f(q1.get("delay_publish_ms"), "", 3),
         "Rata-rata selisih waktu antar PUBLISH (metode jurnal hlm. 107)"),
        ("Jitter antar publish (ms)", f(q0.get("jitter_publish_ms"), "", 3), f(q1.get("jitter_publish_ms"), "", 3),
         "Rata-rata |Δdelay| antar PUBLISH"),
        ("Delay pesan pub→sub (ms)", f(q0.get("delay_message_ms"), "", 3), f(q1.get("delay_message_ms"), "", 3),
         "Butuh log publisher & subscriber bertimestamp"),
        ("Throughput MQTT (Kbps)", f(q0.get("throughput_kbps")), f(q1.get("throughput_kbps")),
         "Bytes/Time span (Tabel III jurnal, hlm. 106)"),
        ("Paket TCP (capture)", f(q0.get("tcp_packets")), f(q1.get("tcp_packets")),
         "Jumlah paket TCP — TIDAK sama dengan jumlah pesan MQTT"),
        ("Pesan MQTT (capture)", f(q0.get("mqtt_packets")), f(q1.get("mqtt_packets")),
         "Jumlah pesan MQTT hasil parsing"),
    ]
    return rows


def analyze_payload(payload):
    """Titik masuk utama fitur MQTT QoS Testing.

    payload = {
      "qos0": {"publisher": (name, bytes)|None, "subscriber": (name, bytes)|None,
               "capture": (name, bytes)|None},
      "qos1": {... sama ...}
    }
    Return dict hasil lengkap untuk UI & export.
    """
    warnings = []
    out = {}
    levels = []
    for label, key in (("QoS 0", "qos0"), ("QoS 1", "qos1")):
        d = payload.get(key) or {}
        pub = sub = cap = None
        pub_w = sub_w = cap_w = []
        if d.get("publisher"):
            name, raw = d["publisher"]
            msgs, pub_w = parse_log(raw, name, "publisher")
            pub = (name, msgs) if msgs else None
        if d.get("subscriber"):
            name, raw = d["subscriber"]
            msgs, sub_w = parse_log(raw, name, "subscriber")
            sub = (name, msgs) if msgs else None
        cap_dict = None
        if d.get("capture"):
            name, raw = d["capture"]
            cap_dict, cap_w = parse_capture(raw, name)
        has_data = bool(pub or sub or cap_dict)
        s = analyze_level(label, pub, sub, cap_dict)
        if not has_data:
            s["kosong"] = True
        if pub is None and d.get("publisher"):
            warnings.extend(pub_w)
        if sub is None and d.get("subscriber"):
            warnings.extend(sub_w)
        warnings.extend(cap_w)
        s["sources"] = {
            "publisher": d.get("publisher", (None,))[0],
            "subscriber": d.get("subscriber", (None,))[0],
            "capture": d.get("capture", (None,))[0],
        }
        out[key] = s
        if has_data:
            levels.append(s)

    q0, q1 = out.get("qos0"), out.get("qos1")
    comparison = {
        "rows": _compare_rows(q0, q1),
        "available": bool(levels),
    }
    return {
        "qos0": q0,
        "qos1": q1,
        "comparison": comparison,
        "conclusion": build_conclusion(q0, q1, q0, q1),
        "warnings": warnings,
        "rumus": RUMUS_MQTT,
        "referensi": REFERENSI_MQTT,
    }
