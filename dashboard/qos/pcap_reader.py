# -*- coding: utf-8 -*-
"""
pcap_reader.py — Pembaca file packet capture untuk MINT QoS Analyzer v5
=======================================================================
Kelompok MINT — IoT Traffic Analytics (PBL: Traffic Generator & Traffic Analyzer)

Mendukung tiga format file hasil capture Wireshark:
  1. PCAP klasik (.pcap)  — 4 varian magic number (little/big endian, mikro/nano detik)
  2. PCAPNG (.pcapng)     — Section Header Block, Interface Description Block,
                            Enhanced Packet Block, Simple Packet Block (termasuk if_tsresol)
  3. CSV hasil ekspor Wireshark (File > Export Packet Dissections > As CSV)

Prinsip penting (dipertahankan dari pengembangan v2, berlaku di v3):
  - Format file DIDETEKSI dari signature bytes (struktur internal), BUKAN dari
    ekstensi nama file. File .pcap yang isinya CSV tetap dibaca sebagai CSV,
    dan file tanpa ekstensi tetap dikenali.
  - Timestamp dibaca dengan presisi penuh (integer + resolusi) sehingga dapat
    dipakai untuk perhitungan delay dan jitter.
  - File rusak/truncated TIDAK membuat aplikasi crash: paket yang masih utuh
    tetap dibaca, sisanya dilaporkan sebagai peringatan.

Output standar: list of dict
  { "no": int, "time_s": float, "epoch": float|None, "src": str, "dst": str,
    "protocol": str, "length": int, "info": str }

BARU V13 — metadata MQTT (dipakai filter Wireshark untuk throughput MQTT):
  Paket TCP di port MQTT (1883/8883) yang memuat minimal SATU pesan MQTT
  UTUH mendapat kunci tambahan "mqtt": [(msgtype, flags, rem_len), ...].
  Pesan yang terbelah di banyak segmen TCP direassemble per arah flow dengan
  semantik Wireshark default (reassemble_mqtt_over_tcp) oleh modul
  mqtt_filter.py — satu-satunya tempat logika tersebut didefinisikan.
  File CSV Wireshark memakai kolom Protocol/Info (attach_mqtt_csv).
"""

import csv
import io
import os
import re
import struct
import datetime

try:                                # relative import dalam paket dashboard.qos
    from . import mqtt_filter
except ImportError:                 # mode uji langsung tanpa paket
    import os as _os
    import sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    import mqtt_filter

# ----------------------------------------------------------------------------
# Batas keamanan
# ----------------------------------------------------------------------------
MAX_PACKETS = 1_000_000        # batas jumlah paket untuk mencegah kehabisan memori
MAX_RECORD_BYTES = 16 * 1024 * 1024   # satu paket > 16 MB dianggap tidak masuk akal
MQTT_TCP_PAYLOAD_CAP = 4 * 1024 * 1024  # batas payload TCP disimpan utk dissect MQTT

# ----------------------------------------------------------------------------
# Magic number PCAP klasik (byte sequence di 4 byte pertama file)
# ----------------------------------------------------------------------------
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),   # little-endian, mikro detik (paling umum)
    b"\xa1\xb2\xc3\xd4": (">", 1e6),   # big-endian, mikro detik
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),   # little-endian, nano detik
    b"\xa1\xb2\x3c\x4d": (">", 1e9),   # big-endian, nano detik
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"     # magic Section Header Block PCAPNG

# Nama protokol transport berdasarkan port (konteks IoT)
PORT_PROTO_TCP = {
    1883: "MQTT/TCP", 8883: "MQTTS/TCP", 80: "HTTP", 8080: "HTTP-alt",
    443: "TLS/HTTPS", 53: "DNS-over-TCP", 25: "SMTP", 22: "SSH",
}
PORT_PROTO_UDP = {
    53: "DNS", 123: "NTP", 67: "DHCP-srv", 68: "DHCP-cli",
    5683: "CoAP", 5684: "CoAPS", 1900: "SSDP", 5353: "mDNS",
}

TCP_FLAG_NAMES = [
    (0x02, "SYN"), (0x12, "SYN,ACK"), (0x10, "ACK"), (0x18, "PSH,ACK"),
    (0x11, "FIN,ACK"), (0x04, "RST"), (0x14, "RST,ACK"), (0x01, "FIN"),
    (0x19, "FIN,PSH,ACK"),
]


class CaptureFormatError(ValueError):
    """Dilempar bila file tidak dapat dibaca sebagai format capture yang didukung."""


# ----------------------------------------------------------------------------
# Deteksi format berdasarkan signature bytes
# ----------------------------------------------------------------------------
def _warn(warnings: list, msg: str, cap: int = 30):
    """Menambah peringatan dengan batas jumlah agar tidak membanjiri UI."""
    if len(warnings) < cap:
        warnings.append(msg)
    elif len(warnings) == cap:
        warnings.append(f"(Peringatan lain disembunyikan — mencapai batas {cap} pesan.)")


def sniff_format(raw: bytes) -> str:
    """
    Menentukan jenis file dari struktur internalnya.
    Return: 'pcap' | 'pcapng' | 'csv' | 'unknown'
    """
    if not raw or len(raw) < 4:
        return "unknown"
    if raw[:4] == PCAPNG_MAGIC:
        return "pcapng"
    if raw[:4] in PCAP_MAGICS:
        return "pcap"
    # CSV: berbasis teks — periksa bahwa sebagian besar byte adalah teks yang
    # dapat dicetak dan ada koma/titik koma atau nama kolom khas Wireshark.
    head = raw[:4096]
    printable = sum(1 for b in head if 9 <= b <= 13 or 32 <= b <= 126 or b >= 128)
    if len(head) and printable / len(head) > 0.9:
        text = head.decode("latin-1", errors="replace").lower()
        if "," in text or ";" in text or "\t" in text:
            keys = ("no.", "no,", '"no', "time", "source", "destination",
                    "protocol", "length", "frame.", "_ws.col")
            if any(k in text for k in keys):
                return "csv"
            # Teks biasa dengan pemisah — coba juga sebagai CSV (kolom dipetakan nanti)
            return "csv"
    return "unknown"


# ----------------------------------------------------------------------------
# Parser lapisan jaringan (dipakai bersama oleh PCAP dan PCAPNG)
# ----------------------------------------------------------------------------
def _ip_text(raw: bytes) -> str:
    try:
        import socket
        return socket.inet_ntop(socket.AF_INET, raw)
    except Exception:
        return "?"


def _ip6_text(raw: bytes) -> str:
    try:
        import socket
        return socket.inet_ntop(socket.AF_INET6, raw)
    except Exception:
        return "?"


def _tcp_flags_text(flags: int) -> str:
    for mask, name in TCP_FLAG_NAMES:
        if flags == mask or (mask == 0x10 and flags == 0x10):
            return name
    parts = []
    if flags & 0x02: parts.append("SYN")
    if flags & 0x10: parts.append("ACK")
    if flags & 0x18 & 0x08: parts.append("PSH")
    if flags & 0x01: parts.append("FIN")
    if flags & 0x04: parts.append("RST")
    if flags & 0x20: parts.append("URG")
    return ",".join(parts) if parts else str(flags)


def _ip_info(src: str, dst: str, proto: str, payload: bytes,
             tcp_flows: dict, sport: int = 0, dport: int = 0) -> str:
    """Membuat teks Info bergaya Wireshark, termasuk deteksi retransmisi sederhana."""
    try:
        if proto in ("TCP", "MQTT/TCP", "MQTTS/TCP", "HTTP", "HTTP-alt",
                     "TLS/HTTPS", "DNS-over-TCP", "SMTP", "SSH"):
            if len(payload) >= 20:
                flags = payload[13]
                seq = struct.unpack("!I", payload[4:8])[0]
                plen = max(0, len(payload) - (payload[12] >> 4) * 4)
                # Deteksi retransmisi sederhana: (seq, panjang payload) yang sama
                # per arah flow sudah pernah muncul sebelumnya.
                key = (src, sport, dst, dport)
                marker = ""
                if plen > 0:
                    seen = tcp_flows.setdefault(key, set())
                    if len(seen) < 50000:            # batas memori per flow
                        if (seq, plen) in seen:
                            marker = "[TCP Retransmission] "
                        seen.add((seq, plen))
                return (f"{marker}{sport} → {dport} [{_tcp_flags_text(flags)}] "
                        f"Seq={seq} Win={struct.unpack('!H', payload[14:16])[0]} Len={plen}")
            return f"{sport} → {dport} TCP"
        if proto == "UDP" or proto in PORT_PROTO_UDP.values() or proto == "DNS":
            return f"{sport} → {dport} Len={len(payload) - 8 if len(payload) >= 8 else len(payload)}"
        if proto == "ICMP":
            if len(payload) >= 2:
                t, code = payload[0], payload[1]
                name = {8: "Echo (ping) request", 0: "Echo (ping) reply",
                        3: "Destination unreachable", 11: "Time-to-live exceeded"}.get(t, f"Type {t}")
                return f"{name} (code={code})"
        if proto == "ICMPv6":
            if len(payload) >= 2:
                t, code = payload[0], payload[1]
                name = {128: "Echo (ping) request", 129: "Echo (ping) reply"}.get(t, f"Type {t}")
                return f"{name} (code={code})"
        if proto == "ARP":
            if len(payload) >= 28:
                oper = struct.unpack("!H", payload[6:8])[0]
                if oper == 1:
                    return f"Who has {_ip_text(payload[24:28])}? Tell {_ip_text(payload[14:18])}"
                return f"{_ip_text(payload[14:18])} is at {payload[8:14].hex(':')}"
            return "ARP"
    except Exception:
        pass
    return ""


def _extract_mqtt_tcp(pkt: bytes, offset: int):
    """V13/V14: ambil metadata TCP untuk dissect MQTT pada pkt, offset menunjuk
    byte pertama header TCP, atau None bila tidak relevan.

    V14: SEMUA frame TCP pada port MQTT disimpan (termasuk frame TANPA payload
    seperti pure ACK) karena modul mqtt_filter kini mengikuti semantik lengkap
    Wireshark: analisis retransmisi/spurious (memerlukan nilai ACK arah
    sebaliknya) dan reassembly PDU per flow (memerlukan seq + payload)."""
    try:
        if len(pkt) < offset + 20:
            return None
        sport, dport = struct.unpack("!HH", pkt[offset:offset + 4])
        if sport not in mqtt_filter.MQTT_PORTS and dport not in mqtt_filter.MQTT_PORTS:
            return None
        doff = (pkt[offset + 12] >> 4) * 4
        body = pkt[offset + doff:]
        if len(body) > MQTT_TCP_PAYLOAD_CAP:
            return None
        seq, ack = struct.unpack("!II", pkt[offset + 4:offset + 12])
        flags = pkt[offset + 13]
        return {"dir": (sport, dport), "seq": seq, "ack": ack,
                "flags": flags, "payload": body}
    except Exception:
        return None


def _parse_l3(pkt: bytes, offset: int, ethertype: int, tcp_flows: dict):
    """Mengurai paket IP/ARP menjadi (src, dst, protocol, info, mqtt_tcp).
    mqtt_tcp: dict {dir, seq, payload TCP} bila paket TCP pada port MQTT."""
    try:
        if ethertype == 0x0800 and len(pkt) >= offset + 1 and (pkt[offset] >> 4) == 4:
            if len(pkt) < offset + 20:
                return "-", "-", "IPv4", "", None
            ihl = (pkt[offset] & 0x0F) * 4
            if ihl < 20 or len(pkt) < offset + ihl:
                return "-", "-", "IPv4", "", None
            frag = struct.unpack("!H", pkt[offset + 6:offset + 8])[0] & 0x1FFF
            src = _ip_text(pkt[offset + 12:offset + 16])
            dst = _ip_text(pkt[offset + 16:offset + 20])
            pnum = pkt[offset + 9]
            payload = pkt[offset + ihl:]
            if pnum == 6:
                proto, info = "TCP", ""
                mqtt_tcp = None
                if frag == 0 and len(payload) >= 4:
                    sport, dport = struct.unpack("!HH", payload[:4])
                    proto = PORT_PROTO_TCP.get(sport) or PORT_PROTO_TCP.get(dport) or "TCP"
                    info = _ip_info(src, dst, proto, payload, tcp_flows, sport, dport)
                    if len(payload) >= 20:
                        mqtt_tcp = _extract_mqtt_tcp(pkt, offset + ihl)
                elif frag != 0:
                    info = "Fragment offset " + str(frag)
                return src, dst, proto, info, mqtt_tcp
            if pnum == 17:
                proto, info = "UDP", ""
                if frag == 0 and len(payload) >= 8:
                    sport, dport = struct.unpack("!HH", payload[:4])
                    proto = PORT_PROTO_UDP.get(sport) or PORT_PROTO_UDP.get(dport) or "UDP"
                    info = _ip_info(src, dst, proto, payload, tcp_flows, sport, dport)
                return src, dst, proto, info, None
            if pnum == 1:
                return src, dst, "ICMP", _ip_info(src, dst, "ICMP", payload, tcp_flows), None
            return src, dst, {41: "IPv6", 47: "GRE", 50: "ESP", 89: "OSPF"}.get(pnum, f"IPv4 (proto {pnum})"), "", None
        if ethertype == 0x86DD and len(pkt) >= offset + 40 and (pkt[offset] >> 4) == 6:
            src = _ip6_text(pkt[offset + 8:offset + 24])
            dst = _ip6_text(pkt[offset + 24:offset + 40])
            nh = pkt[offset + 6]
            payload = pkt[offset + 40:]
            if nh in (6, 17) and payload:
                proto = "TCP" if nh == 6 else "UDP"
                info = ""
                mqtt_tcp = None
                if len(payload) >= 4:
                    sport, dport = struct.unpack("!HH", payload[:4])
                    if nh == 6:
                        proto = PORT_PROTO_TCP.get(sport) or PORT_PROTO_TCP.get(dport) or "TCP"
                        info = _ip_info(src, dst, proto, payload, tcp_flows, sport, dport)
                        if len(payload) >= 20:
                            mqtt_tcp = _extract_mqtt_tcp(pkt, offset + 40)
                    else:
                        proto = PORT_PROTO_UDP.get(sport) or PORT_PROTO_UDP.get(dport) or "UDP"
                        info = _ip_info(src, dst, proto, payload, tcp_flows, sport, dport)
                return src, dst, proto, info, mqtt_tcp
            if nh == 58:
                return src, dst, "ICMPv6", _ip_info(src, dst, "ICMPv6", payload, tcp_flows), None
            return src, dst, "IPv6", "", None
        if ethertype == 0x0806:
            return "-", "-", "ARP", _ip_info("", "", "ARP", pkt[offset:], tcp_flows), None
    except Exception:
        pass
    return "-", "-", "Lainnya", "", None


def _parse_link_layer(pkt: bytes, linktype: int, tcp_flows: dict):
    """
    Menguraikan header lapisan tautan (link layer) sesuai link type,
    lalu lanjut ke _parse_l3. Return (src, dst, protocol, info, mqtt_tcp).
    """
    ethertype = None
    offset = 0
    try:
        if linktype == 1 and len(pkt) >= 14:                     # Ethernet
            ethertype = struct.unpack("!H", pkt[12:14])[0]
            offset = 14
            # Lewati tag VLAN (802.1Q / 802.1ad / 802.1QinQ)
            while ethertype in (0x8100, 0x88A8, 0x9100) and len(pkt) >= offset + 4:
                ethertype = struct.unpack("!H", pkt[offset + 2:offset + 4])[0]
                offset += 4
        elif linktype in (101, 12, 14, 228, 229) and len(pkt) >= 1:   # Raw IP
            v = pkt[0] >> 4
            ethertype = 0x0800 if v == 4 else (0x86DD if v == 6 else None)
        elif linktype == 0 and len(pkt) >= 4:                    # BSD loopback/null
            v = pkt[4] >> 4
            ethertype = 0x0800 if v == 4 else (0x86DD if v == 6 else None)
            offset = 4
        elif linktype == 113 and len(pkt) >= 16:                 # Linux cooked (SLL v1)
            ethertype = struct.unpack("!H", pkt[14:16])[0]
            offset = 16
        elif linktype == 276 and len(pkt) >= 20:                 # Linux cooked (SLL v2)
            ethertype = struct.unpack("!H", pkt[14:16])[0]
            offset = 20
        elif linktype in (105, 107, 119, 127, 163, 165):          # 802.11 dsb.
            return "-", "-", "802.11", "", None                  # tidak diuraikan detail
        elif linktype == 9 and len(pkt) >= 24:                   # PRISM
            ethertype = struct.unpack("!H", pkt[22:24])[0] if len(pkt) >= 24 else None
            offset = 24
        else:
            # Link type tak dikenal: coba tebak Ethernet bila polanya cocok
            if len(pkt) >= 16 and pkt[12:14] in (b"\x08\x00", b"\x86\xdd", b"\x08\x06"):
                ethertype = struct.unpack("!H", pkt[12:14])[0]
                offset = 14
    except Exception:
        pass
    if ethertype is None:
        return "-", "-", "Lainnya", "", None
    return _parse_l3(pkt, offset, ethertype, tcp_flows)


# ----------------------------------------------------------------------------
# Parser PCAP klasik
# ----------------------------------------------------------------------------
def read_pcap(raw: bytes) -> tuple:
    """Membaca PCAP klasik (4 varian magic, mikro/nano detik)."""
    if len(raw) < 24:
        raise CaptureFormatError(
            "File PCAP terlalu kecil (kurang dari 24 byte header) atau rusak. "
            "Unggah ulang file capture yang lengkap.")
    endian, scale = PCAP_MAGICS.get(raw[:4], (None, None))
    if endian is None:
        raise CaptureFormatError(
            "Signature PCAP tidak dikenal. File bukan PCAP klasik yang valid.")
    version_major, version_minor, _thiszone, _sigfigs, _snaplen, linktype = \
        struct.unpack(endian + "HHIIII", raw[4:24])
    warnings = []
    if version_major > 2:
        warnings.append(f"Versi PCAP {version_major}.{version_minor} tidak standar; "
                        "pembacaan tetap dilanjutkan.")
    packets = []
    tcp_flows = {}
    pos = 24
    n = 0
    truncated = False
    while pos + 16 <= len(raw):
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", raw[pos:pos + 16])
        pos += 16
        if incl_len == 0 and orig_len == 0 and ts_sec == 0:
            continue   # blok kosong
        if incl_len > MAX_RECORD_BYTES:
            warnings.append(f"Paket #{n + 1} dilewati: ukuran record mencurigakan "
                            f"({incl_len:,} byte).")
            break
        if pos + incl_len > len(raw):
            warnings.append(f"File PCAP terpotong di paket #{n + 1}; "
                            f"{n} paket yang utuh tetap dianalisis.")
            truncated = True
            break
        data = raw[pos:pos + incl_len]
        pos += incl_len
        # Timestamp: integer mikro/nano detik sejak epoch — presisi terjaga
        units = ts_sec * int(scale) + min(ts_frac, int(scale) - 1)
        src, dst, proto, info, mqtt_tcp = _parse_link_layer(data, linktype, tcp_flows)
        length = orig_len if orig_len > 0 else incl_len
        n += 1
        packets.append({
            "no": n,
            "units": units,
            "resolution": 1.0 / scale,
            "epoch": ts_sec + ts_frac / scale,
            "time_s": None,           # dihitung relatif setelah semua paket terkumpul
            "src": src, "dst": dst, "protocol": proto,
            "length": length,
            "info": info,
        })
        if mqtt_tcp:
            packets[-1]["_mqtt_tcp"] = mqtt_tcp
        if n >= MAX_PACKETS:
            warnings.append(f"Jumlah paket mencapai batas {MAX_PACKETS:,}; sisanya tidak dibaca.")
            break
    if not packets:
        raise CaptureFormatError(
            "Tidak ada paket yang dapat dibaca dari file PCAP ini. "
            "Kemungkinan file kosong atau rusak.")
    _finalize_time(packets)
    _attach_mqtt(packets, warnings)
    meta = {
        "kind": "pcap",
        "label": f"PCAP klasik (endianness {'little' if endian == '<' else 'big'}, "
                 f"{'nano' if scale > 1e6 else 'mikro'} detik)",
        "linktype": linktype,
        "linktype_note": _linktype_name(linktype),
        "warnings": warnings,
    }
    return packets, meta


# ----------------------------------------------------------------------------
# Parser PCAPNG
# ----------------------------------------------------------------------------
def _parse_options(body: bytes, start: int, endian: str) -> dict:
    """Mengurai blok opsi PCAPNG: {code: bytes} (nilai mentah, tanpa padding)."""
    opts = {}
    pos = start
    while pos + 4 <= len(body):
        code, olen = struct.unpack(endian + "HH", body[pos:pos + 4])
        pos += 4
        if code == 0:               # opt_endofopt
            break
        if pos + olen > len(body):
            break
        opts[code] = body[pos:pos + olen]
        pos += (olen + 3) // 4 * 4  # pad ke kelipatan 4
    return opts


def _tsresol_to_float(val: int) -> float:
    """Konversi nilai opsi if_tsresol menjadi resolusi dalam detik per unit."""
    if val & 0x80:                  # pangkat 2 (biner)
        return 1.0 / (2 ** (val & 0x7F))
    return 10.0 ** -(val & 0x7F)    # pangkat 10 (desimal); default 6 = mikro detik


def read_pcapng(raw: bytes) -> tuple:
    """Membaca PCAPNG: SHB, IDB (if_tsresol, linktype), EPB, SPB."""
    if len(raw) < 28:
        raise CaptureFormatError(
            "File PCAPNG terlalu kecil atau rusak (header Section Header Block tidak utuh).")
    packets = []
    warnings = []
    tcp_flows = {}
    interfaces = []            # [{linktype, tsresol}] per Interface Description Block
    pos = 0
    n = 0
    endian = "<"
    section_shb = 0
    while pos + 12 <= len(raw):
        btype, blen = struct.unpack("<II", raw[pos:pos + 8])
        # PCAPNG memungkinkan endianness berubah per Section (SHB baru)
        if btype == 0x0A0D0D0A:
            bom = raw[pos + 8:pos + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            btype, blen = struct.unpack(endian + "II", raw[pos:pos + 8])
            section_shb += 1
        if blen < 12 or pos + blen > len(raw):
            warnings.append("Struktur blok PCAPNG tidak valid pada offset "
                            f"{pos}; pembacaan dihentikan dengan {n} paket utuh.")
            break
        body = raw[pos + 8:pos + blen - 4]
        try:
            if btype == 0x00000001:                       # Interface Description Block
                if len(body) >= 8:
                    lt, _res, _snap = struct.unpack(endian + "HHI", body[:8])
                    opts = _parse_options(body, 8, endian)
                    tsres = _tsresol_to_float(opts[9][0]) if 9 in opts and opts[9] else 1e-6
                    interfaces.append({"linktype": lt, "tsresol": tsres})
            elif btype == 0x00000006:                     # Enhanced Packet Block
                if len(body) >= 20:
                    iface, ts_hi, ts_lo, caplen, orig_len = struct.unpack(endian + "IIIII", body[:20])
                    iface_info = interfaces[iface] if 0 <= iface < len(interfaces) else None
                    if iface_info is None:
                        # IDB belum terbaca (file tidak standar) — pakai default
                        warnings.append(f"Paket #{n + 1}: Interface ID {iface} tidak dikenal; "
                                        "memakai resolusi waktu default (mikro detik).")
                        iface_info = {"linktype": 1, "tsresol": 1e-6}
                    start = 20
                    data = body[start:start + caplen]
                    if len(data) < caplen:
                        _warn(warnings, f"Paket #{n + 1}: data paket terpotong.")
                    units = (ts_hi << 32) | ts_lo
                    src, dst, proto, info, mqtt_tcp = _parse_link_layer(data, iface_info["linktype"], tcp_flows)
                    n += 1
                    packets.append({
                        "no": n,
                        "units": units,
                        "resolution": iface_info["tsresol"],
                        "epoch": units * iface_info["tsresol"],
                        "time_s": None,
                        "src": src, "dst": dst, "protocol": proto,
                        "length": orig_len if orig_len > 0 else caplen,
                        "info": info,
                    })
                    if mqtt_tcp:
                        packets[-1]["_mqtt_tcp"] = mqtt_tcp
                    if n >= MAX_PACKETS:
                        warnings.append(f"Jumlah paket mencapai batas {MAX_PACKETS:,}; sisanya tidak dibaca.")
                        break
            elif btype == 0x00000003:                     # Simple Packet Block (tanpa timestamp)
                if len(body) >= 4:
                    orig_len = struct.unpack(endian + "I", body[:4])[0]
                    caplen = min(len(body) - 4, orig_len if orig_len > 0 else len(body) - 4)
                    data = body[4:4 + caplen]
                    src, dst, proto, info, mqtt_tcp = _parse_link_layer(data, 1, tcp_flows)
                    n += 1
                    packets.append({
                        "no": n, "units": None, "resolution": None,
                        "epoch": None, "time_s": None,
                        "src": src, "dst": dst, "protocol": proto,
                        "length": orig_len if orig_len > 0 else caplen,
                        "info": info,
                    })
                    if mqtt_tcp:
                        packets[-1]["_mqtt_tcp"] = mqtt_tcp
                    _warn(warnings, "Ada paket dengan Simple Packet Block (tanpa timestamp); "
                                    "paket semacam ini dikecualikan dari perhitungan "
                                    "delay/jitter.")
            # blok lain (NRB, ISB, custom, dsb.) diabaikan dengan aman
        except Exception as e:
            warnings.append(f"Gagal mengurai blok pada offset {pos}: {e}")
        pos += blen
        if n >= MAX_PACKETS:
            break
    if not packets:
        raise CaptureFormatError(
            "Tidak ada paket yang dapat dibaca dari file PCAPNG ini. "
            "Kemungkinan file kosong, rusak, atau bukan PCAPNG.")
    no_ts = sum(1 for p in packets if p["units"] is None)
    _finalize_time(packets)
    _attach_mqtt(packets, warnings)
    lts = sorted({i["linktype"] for i in interfaces}) or [1]
    meta = {
        "kind": "pcapng",
        "label": "PCAPNG (Enhanced Packet Block)",
        "linktype": lts[0],
        "linktype_note": ", ".join(_linktype_name(x) for x in lts),
        "sections": section_shb,
        "interfaces": len(interfaces) or 1,
        "warnings": warnings,
    }
    if no_ts:
        meta["warnings"] = warnings
    return packets, meta


def _linktype_name(lt: int) -> str:
    names = {
        0: "BSD loopback (NULL)", 1: "Ethernet", 9: "PRISM", 12: "Raw IPv4",
        101: "Raw IP", 105: "IEEE 802.11", 113: "Linux SLL v1", 114: "Linux SLL",
        127: "Radiotap + 802.11", 143: "Ethernet (dot3)", 147: "USB",
        228: "Raw IPv4", 229: "Raw IPv6", 276: "Linux SLL v2",
    }
    return names.get(lt, f"Link type {lt}")


# ----------------------------------------------------------------------------
# Parser CSV Wireshark
# ----------------------------------------------------------------------------
_CSV_DECIMAL = re.compile(r"^(-?\d+),(\d+)$")            # 12,3456 → 12.3456
_TZ_TAIL = re.compile(r"\s+[A-Za-z]{1,5}$")              # " ... WIB" / " ... UTC"
_NS_TOKEN = re.compile(r"^(-?)(\d+)(?:[.,](\d+))?$")     # detik dengan fraksi desimal
_DT_FRAC = re.compile(r"\.(\d+)")                        # fraksi pada teks tanggal


def _to_ns(tok):
    """Konversi token angka detik ke INTEGER NANOSECONDS (presisi penuh).
    Float64 hanya ~15-16 digit signifikan sehingga epoch + nanodetik akan rusak
    bila diparse sebagai float; integer menjaga presisi delay/jitter."""
    if tok is None:
        return None
    s = str(tok).strip().strip('"').replace("\u00a0", "")
    m = _NS_TOKEN.match(s)
    if not m:
        return None
    sign = -1 if m.group(1) else 1
    frac = ((m.group(3) or "") + "000000000")[:9]
    return sign * (int(m.group(2)) * 1_000_000_000 + int(frac))


def _clean_numeric_token(tok):
    """Menormalkan token angka biasa (koma desimal → titik): float atau None."""
    if tok is None:
        return None
    s = str(tok).strip().strip('"').replace("\u00a0", "")
    m = _CSV_DECIMAL.match(s)
    if m:
        s = m.group(1) + "." + m.group(2)
    try:
        return float(s)
    except Exception:
        return None


def _parse_time_column(series):
    """
    Mengubah kolom waktu menjadi detik (relative) + epoch bila tersedia.
    Menangani: frame.time_relative, frame.time_epoch, Time (detik relatif),
    frame.time / Time (teks tanggal seperti 'Sep 25, 2025 10:00:00.123456000 WIB').
    Presisi nanodetik dijaga dengan aritmetika integer.
    """
    n = len(series)

    # 1) Coba angka langsung → integer nanodetik
    ns = [_to_ns(v) for v in series]
    n_numeric = sum(1 for v in ns if v is not None)
    if n_numeric >= max(1, int(0.8 * n)):
        # Heuristik: epoch bila nilai > ~1 miliar detik (timestamp unix)
        looks_epoch = sum(1 for v in ns if v is not None and v > 10 ** 18) > max(1, n_numeric // 2)
        if looks_epoch:
            base = min(v for v in ns if v is not None)
            rel = [None if v is None else (v - base) / 1e9 for v in ns]
            epoch = [None if v is None else v / 1e9 for v in ns]
        else:
            rel = [None if v is None else v / 1e9 for v in ns]
            epoch = [None] * n
        return rel, epoch

    # 2) Coba teks tanggal-waktu (fraksi >6 digit dipertahankan sebagai nanodetik)
    parsed = []
    for v in series:
        s = str(v).strip().strip('"')
        if not s or s.lower() in ("nan", "none", "nat"):
            parsed.append(None)
            continue
        s2 = _TZ_TAIL.sub("", s)
        m = _DT_FRAC.search(s2)
        extra_ns = 0
        if m:
            frac_str = m.group(1)
            s6 = s2[:m.start(1)] + frac_str[:6].ljust(6, "0") + s2[m.end(1):]
            if len(frac_str) > 6:
                extra_ns = int(frac_str[6:].ljust(3, "0")[:3])
        else:
            s6 = s2
        dt = None
        for fmt in ("%b %d, %Y %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S.%f",
                    "%b %d, %Y %H:%M:%S", "%Y-%m-%d %H:%M:%S",
                    "%d/%m/%Y %H:%M:%S.%f", "%m/%d/%Y %H:%M:%S.%f"):
            try:
                dt = datetime.datetime.strptime(s6, fmt)
                break
            except Exception:
                continue
        parsed.append((dt, extra_ns) if dt is not None else None)
    n_ok = sum(1 for p in parsed if p is not None)
    if n_ok >= max(1, int(0.8 * n)):
        base = min(p for p in parsed if p is not None)
        rel = [None if p is None else
               (p[0] - base[0]).total_seconds() + (p[1] - base[1]) / 1e9
               for p in parsed]
        epoch = [None if p is None else p[0].timestamp() + p[1] / 1e9 for p in parsed]
        return rel, epoch
    return [None] * n, [None] * n


def read_csv(raw: bytes) -> tuple:
    """Membaca CSV hasil ekspor Wireshark dengan berbagai variasi kolom dan angka."""
    # --- Dekoding teks ---
    text = None
    enc_used = None
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            text = raw.decode(enc)
            enc_used = enc
            break
        except Exception:
            continue
    if text is None:
        raise CaptureFormatError("File tidak dapat dibaca sebagai teks CSV "
                                 "(encoding tidak dikenal).")

    # --- Deteksi delimiter (koma / titik koma / tab) ---
    first_lines = text[:8192].splitlines()
    counts = {",": 0, ";": 0, "\t": 0}
    for line in first_lines:
        counts[","] += line.count(",")
        counts[";"] += line.count(";")
        counts["\t"] += line.count("\t")
    delimiter = max(counts, key=counts.get)
    if counts[delimiter] == 0:
        delimiter = ","

    # --- Uraikan CSV dengan modul bawaan Python ("csv") ---
    # PERBAIKAN V5.1: sebelumnya blok ini memakai pandas.read_csv sehingga
    # instalasi baru yang hanya menginstal requirements.txt gagal dengan
    # "No module named 'pandas'". Modul csv bawaan Python sudah mencakup
    # seluruh kebutuhan pembacaan ekspor Wireshark: delimiter kustom,
    # field ber-kutip, dan nilai yang berisi koma/baris baru di dalam kutip —
    # tanpa dependency tambahan.
    try:
        rows_raw = list(csv.reader(io.StringIO(text, newline=""), delimiter=delimiter))
    except csv.Error as e:
        line_no = getattr(e, "lineno", None)
        lokasi = f" (sekitar baris {line_no})" if line_no else ""
        raise CaptureFormatError(
            f"CSV tidak dapat diuraikan{lokasi}: {e}. "
            "Ekspor ulang dari Wireshark: File > Export Packet Dissections > As CSV.")

    # Buang baris kosong di mana pun posisinya (setara skip_blank_lines=True).
    rows_raw = [r for r in rows_raw if any(str(c).strip() for c in r)]

    if not rows_raw:
        raise CaptureFormatError("File CSV tidak berisi data paket (kosong).")

    # Baris pertama = header (setara header=0 pada pandas).
    header = [str(c).strip() for c in rows_raw[0]]
    ncols = len(header)

    # Samakan panjang baris data dengan header:
    #   - baris lebih pendek  -> dilengkapi "" (setara perilaku pandas),
    #   - baris lebih panjang -> kelebihan field digabung ke kolom terakhir
    #     (kolom teks "Info" pada ekspor Wireshark yang tidak ter-kutip).
    norm_rows = []
    for r in rows_raw[1:]:
        if len(r) < ncols:
            r = r + [""] * (ncols - len(r))
        elif len(r) > ncols:
            r = r[:ncols - 1] + [delimiter.join(r[ncols - 1:])]
        norm_rows.append(r)

    if not norm_rows:
        raise CaptureFormatError("File CSV tidak berisi data paket (kosong).")

    # --- Pemetaan nama kolom dengan toleransi variasi ---
    # Normalisasi: huruf kecil, hanya a-z0-9 (titik/spasi/underscore/underscore/
    # tanda baca dihapus) sehingga "Time (s)", "frame.time_epoch", "_ws.col.info"
    # dan variasinya saling cocok.
    def _nkey(s):
        return re.sub(r"[^a-z0-9]", "", str(s).strip().strip('"').lower())

    low = {}
    col_index = {}            # nama header persis -> indeks kolom pertama
    for idx, c in enumerate(header):
        if c not in col_index:
            col_index[c] = idx
        k = _nkey(c)
        if k and k not in low:
            low[k] = c

    def find(*names):
        for n in names:
            k = _nkey(n)
            if k in low:
                return low[k]
        return None

    def cell(i, col):
        """Akses sel baris i kolom bernama col (setara df[col].iat[i])."""
        return norm_rows[i][col_index[col]]

    def _proto_of(i):
        """Nama protokol utama baris i (V6: dukung rantai frame.protocols)."""
        if not proto_col:
            return "Unknown"
        v = str(cell(i, proto_col)).strip()
        if proto_chain:
            parts = [s for s in v.split(":") if s.strip()]
            return parts[-1].strip().upper() if parts else "Unknown"
        return v or "Unknown"

    no_col = find("no.", "no", "frame.number", "#", "frame")
    time_col = find("frame.time_relative", "time", "time(s)", "frame.timeepoch",
                    "frame.time", "timestamp", "rel.time", "elapsed")
    src_col = find("source", "ip.src", "src", "sourceaddress", "eth.src", "ipv6.src")
    dst_col = find("destination", "ip.dst", "dst", "destinationaddress", "eth.dst", "ipv6.dst")
    proto_col = find("protocol", "_ws.col.protocol", "proto")
    proto_chain = False
    if proto_col is None:
        # V6: cadangan kolom "frame.protocols" — nama protokol utama diambil
        # dari lapisan TERAKHIR rantai (lapisan teratas), mis.
        # "eth:ethertype:ip:tcp:http" -> HTTP. Klasifikasi tetap eksklusif
        # (satu paket satu kategori), dipakai tabel Porsi Protokol V6.
        fp = find("frame.protocols")
        if fp is not None:
            proto_col = fp
            proto_chain = True
    len_col = find("length", "frame.len", "frame.cap_len", "bytes", "packetlength", "totallength")
    info_col = find("info", "_ws.col.info", "details", "summary")

    if time_col is None:
        raise CaptureFormatError(
            "Kolom waktu (Time / frame.time_relative / frame.time_epoch) tidak ditemukan. "
            "Ekspor ulang dari Wireshark: File > Export Packet Dissections > As CSV.")
    # V15: kolom panjang paket TIDAK wajib. File referensi perhitungan manual
    # (mis. 1552(2).csv: No;Time;...;delay...;jitter) tidak memiliki kolom
    # Length — panjang dianggap 0 dan throughput tetap tidak dihitung tanpa
    # angka palsu, namun Delay/Jitter tetap dapat dihitung dari kolom Time.
    # (len_col None ditandai pada meta.warnings di bawah.)

    rel, epoch = _parse_time_column([cell(i, time_col) for i in range(len(norm_rows))])

    # --- Rakit baris paket ---
    packets = []
    warnings = []
    if proto_chain:
        warnings.append("Nama protokol diambil dari kolom frame.protocols "
                        "(lapisan teratas rantai protokol) untuk tabel Porsi Protokol.")
    bad_time = 0
    bad_len = 0
    total_len = len(norm_rows)
    n = 0
    for i in range(total_len):
        t = rel[i]
        if t is None:
            bad_time += 1
            continue
        if len_col is not None:
            ln = _clean_numeric_token(cell(i, len_col))
            if ln is None:
                bad_len += 1
                ln = 0.0
        else:
            ln = 0.0
        n += 1
        packets.append({
            "no": int(_clean_numeric_token(cell(i, no_col)) or n) if no_col else n,
            "time_s": float(t),
            "epoch": epoch[i],
            "src": str(cell(i, src_col)).strip() if src_col else "-",
            "dst": str(cell(i, dst_col)).strip() if dst_col else "-",
            "protocol": _proto_of(i),
            "length": int(ln),
            "info": str(cell(i, info_col)).strip() if info_col else "",
        })

    if not packets:
        raise CaptureFormatError(
            "Tidak ada baris CSV dengan waktu yang dapat dibaca. Periksa kolom Time "
            "(harus berupa detik relatif, epoch, atau teks tanggal-waktu).")
    if bad_time:
        warnings.append(f"{bad_time:,} baris dilewati karena waktu tidak dapat dibaca.")
    if bad_len:
        warnings.append(f"{bad_len:,} baris memiliki panjang paket tidak valid (dihitung 0).")
    if len_col is None:
        warnings.append("Kolom panjang paket (Length) tidak ditemukan pada CSV ini — "
                        "panjang paket dianggap 0 byte sehingga THROUGHPUT tidak dihitung "
                        "(tidak ada angka palsu); Delay, Jitter, dan analisis waktu tetap "
                        "dapat dihitung dari kolom Time.")

    _finalize_time(packets)
    _attach_mqtt(packets, warnings)
    meta = {
        "kind": "csv",
        "label": f"CSV Wireshark (delimiter {'koma' if delimiter == ',' else 'titik koma' if delimiter == ';' else 'tab'}, encoding {enc_used})",
        "linktype": None,
        "linktype_note": None,
        "columns": {k: (str(v) if v else None) for k, v in
                    {"no": no_col, "time": time_col, "src": src_col, "dst": dst_col,
                     "proto": proto_col, "len": len_col, "info": info_col}.items()},
        "warnings": warnings,
    }
    return packets, meta


# ----------------------------------------------------------------------------
# Utilitas bersama
# ----------------------------------------------------------------------------
def _finalize_time(packets):
    """Menghitung waktu relatif (detik) terhadap paket pertama yang bertimestamp."""
    base_units = None
    base_res = None
    base_epoch = None
    for p in packets:
        if p["time_s"] is not None:
            continue
        if p.get("units") is not None:
            if base_units is None:
                base_units, base_res = p["units"], p["resolution"]
            p["time_s"] = (p["units"] - base_units) * p["resolution"]
        elif p.get("time_s") is None and p.get("epoch") is not None:
            if base_epoch is None:
                base_epoch = p["epoch"]
            p["time_s"] = p["epoch"] - base_epoch


def _attach_mqtt(packets, warnings):
    """V13: tempel metadata MQTT (reassembly per flow) — tidak pernah crash.
    Pada PCAP gunakan reassembly semantik Wireshark; PAKET dari parser ini
    sudah membawa kunci _mqtt_tcp. Tanpa kunci itu (kasus tak terduga),
    paket dilewati dari dissect MQTT."""
    try:
        if any("_mqtt_tcp" in p for p in packets):
            mqtt_filter.attach_mqtt_reassembly(packets)
        else:
            # PCAP/PCAPNG di port MQTT yang tidak terparse penuh (mis. link
            # layer 802.11) — pakai identifikasi kolom protokol (CSV-style).
            mqtt_filter.attach_mqtt_csv(packets)
    except Exception as e:
        warnings.append(f"Metadata MQTT (V13) tidak dapat dibangun: {e}")


def read_capture(raw: bytes, filename: str = "") -> tuple:
    """
    Titik masuk utama: deteksi format dari SIGNATURE FILE (bukan ekstensi),
    lalu pilih parser yang sesuai. Return (packets, meta).
    """
    kind = sniff_format(raw)
    if kind == "pcap":
        return read_pcap(raw)
    if kind == "pcapng":
        return read_pcapng(raw)
    if kind == "csv":
        return read_csv(raw)

    # Signature tidak dikenal — beri pesan yang membantu, dengan dukungan
    # cadangan ke library dpkt bila terpasang (menambah ketahanan).
    ext = os.path.splitext(filename.lower())[1]
    dpkt_err = None
    if ext in (".pcap", ".pcapng", ".cap"):
        try:
            return _read_with_dpkt(raw, ext)
        except Exception as e:
            dpkt_err = e

    hint = {
        ".pcap": "Signature file tidak cocok dengan PCAP klasik.",
        ".pcapng": "Signature file tidak cocok dengan PCAPNG.",
        ".csv": "File tidak terbaca sebagai teks CSV.",
    }.get(ext, "Ekstensi file: " + (ext or "tidak ada") + ".")
    raise CaptureFormatError(
        "Format file tidak dikenali berdasarkan isi (signature) file. " + hint +
        " Format yang didukung: .pcap, .pcapng, dan CSV hasil ekspor Wireshark. "
        "Pastikan file tidak kosong dan tidak rusak."
        + (f" (Upaya cadangan dpkt juga gagal: {dpkt_err})" if dpkt_err else ""))


def _read_with_dpkt(raw: bytes, ext: str) -> tuple:
    """Cadangan: gunakan library dpkt (stabil dan populer) bila parser utama gagal."""
    import dpkt
    packets = []
    tcp_flows = {}
    n = 0
    linktype = 1
    if ext == ".pcap":
        reader = dpkt.pcap.Reader(io.BytesIO(raw))
        linktype = reader.datalink()
        for ts, buf, *_ in reader:
            n += 1
            ts_frac_units = int(round(ts * 1e9))
            src, dst, proto, info, mqtt_tcp = _parse_link_layer(buf, linktype, tcp_flows)
            packets.append({
                "no": n, "units": ts_frac_units, "resolution": 1e-9,
                "epoch": ts, "time_s": None,
                "src": src, "dst": dst, "protocol": proto,
                "length": len(buf), "info": info,
            })
            if mqtt_tcp:
                packets[-1]["_mqtt_tcp"] = mqtt_tcp
    else:
        reader = dpkt.pcapng.Reader(io.BytesIO(raw))
        for ts, buf, *_ in reader:
            n += 1
            ts_frac_units = int(round(ts * 1e9))
            src, dst, proto, info, mqtt_tcp = _parse_link_layer(buf, 1, tcp_flows)
            packets.append({
                "no": n, "units": ts_frac_units, "resolution": 1e-9,
                "epoch": ts, "time_s": None,
                "src": src, "dst": dst, "protocol": proto,
                "length": len(buf), "info": info,
            })
            if mqtt_tcp:
                packets[-1]["_mqtt_tcp"] = mqtt_tcp
    if not packets:
        raise CaptureFormatError("dpkt tidak menemukan paket dalam file ini.")
    _finalize_time(packets)
    _attach_mqtt(packets, [])
    meta = {
        "kind": "pcap" if ext == ".pcap" else "pcapng",
        "label": f"{'PCAP klasik' if ext == '.pcap' else 'PCAPNG'} via library dpkt (mode cadangan)",
        "linktype": linktype,
        "linktype_note": _linktype_name(linktype),
        "warnings": [],
    }
    return packets, meta
