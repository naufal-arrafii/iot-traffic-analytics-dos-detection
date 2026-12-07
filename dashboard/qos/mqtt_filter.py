# -*- coding: utf-8 -*-
"""
mqtt_filter.py — Dukungan filter Wireshark MQTT untuk MINT QoS Analyzer V14
===========================================================================
Kelompok MINT — IoT Traffic Analytics
Developed by Steven Chandra Wijaya

PERUBAHAN V14 (AKURASI THROUGHPUT):
  Logika dissect MQTT + reassembly ditulis ulang agar set frame yang lolos
  filter `mqtt` SAMA dengan display filter Wireshark (diverifikasi pada
  1552.pcapng: byte display Wireshark 75.602 B — hasil aplikasi V14 persis
  sama; V13 memberi 76.615 B karena dua perilaku berbeda, lihat di bawah).
  Referensi semantik: packet-tcp.c (tcp_analyze_seq, desegment_tcp,
  tcp_dissect_pdus) dan packet-mqtt.c (get_mqtt_pdu_len, dissect_mqtt)
  Wireshark master.

  Yang mengikuti Wireshark persis:
    * PDU MQTT lengkap (apa pun jenis pesannya, termasuk PDU malformed)
      membuat frame tampil sebagai MQTT sehingga lolos filter `mqtt`;
      get_mqtt_pdu_len TIDAK memvalidasi msgtype dan membaca varint hingga
      10 byte (FT_VARINT_MAX_LEN).
    * PDU yang terbelah di banyak segmen TCP dihitung SEKALI pada frame yang
      MENYELESAIKAN reassembly (frame "TCP segment of a reassembled PDU"
      tidak lolos filter).
    * RETRANSMISI MURNI (semua byte sudah pernah terlihat: seq+len <= nextseq)
      TIDAK dipanggil ke dissector (TCP_A_RETRANSMISSION -> "Retransmitted
      TCP segment data") sehingga TIDAK lolos filter. [V13 salah: didisect
      mandiri]
    * RETRANSMISI SPURIOUS (seq+len <= ACK terakhir arah sebaliknya) juga
      tidak didisect (TCP_A_SPURIOUS_RETRANSMISSION).
    * RETRANSMISI DENGAN DATA TAMBAHAN yang seq-nya PERSIS sama dengan awal
      PDU yang masih direassemble (MSP exact-match, packet-tcp.c hlm.
      desegment_tcp): Wireshark mengabaikan SELURUH segmen — byte tambahannya
      tidak pernah masuk reassembly sehingga PDU itu tidak pernah selesai dan
      frame penyelesaiannya tidak lolos filter. [Kasus nyata 1552.pcapng:
      PUBLISH JPEG kamera, frame 2883 vs 2879 -> frame penyelesai 2905 tidak
      dihitung Wireshark]
    * Overlap dengan data baru di ekor dianggap retransmisi generik (dan
      diabaikan) bila datang lambat setelah ACK terakhir (t >= iRTT, atau
      3 ms bila iRTT tidak diketahui) dan tidak melanjutkan MSP aktif.
    * Skip berbasis flag TCP dilewati (frame tetap diproses) bila ada MSP
      aktif yang mencakup segmen itu (has_unfinished_msp, packet-tcp.c).

  Ukuran byte yang dipakai throughput adalah UKURAN FRAME (frame.len —
  termasuk header Ethernet/IP/TCP) dan durasi = paket pertama s.d. terakhir
  yang LOLOS FILTER — keduanya konsisten dengan statistik Wireshark.

BAGIAN UTAMA:
  1. Diseksi + reassembly semantik Wireshark (di atas).
  2. Parser filter gaya Wireshark (subset): `mqtt`, `mqtt.msgtype == 3`,
     `mqtt.qos`, `mqtt.retain`, `mqtt.dup`, operator == != > < >= <=,
     logika && || and or, dan tanda kurung. Kesalahan sintaks menghasilkan
     pesan Indonesia yang jelas (tidak pernah crash).
  3. Pemetaan untuk file CSV Wireshark: paket MQTT dikenali dari kolom
     Protocol ("MQTT"/"MQTTS"/"MQTT/TCP") dan msgtype dari teks Info
     (format kolom Info Wireshark: "Publish Message", "Connect Command",
     "Ping Request", dst. — persis value_string packet-mqtt.c).
"""

import re

# Port MQTT yang didisect Wireshark secara default (mqtt.tcp.port 1883/8883)
MQTT_PORTS = (1883, 8883)

# Nama jenis pesan MQTT (penulisan singkat untuk UI/laporan)
MSG_TYPE_NAMES = {
    1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK", 5: "PUBREC",
    6: "PUBREL", 7: "PUBCOMP", 8: "SUBSCRIBE", 9: "SUBACK", 10: "UNSUBSCRIBE",
    11: "UNSUBACK", 12: "PINGREQ", 13: "PINGRESP", 14: "DISCONNECT", 15: "AUTH",
}

# String kolom Info Wireshark per msgtype (persis mqtt_msgtype_vals pada
# packet-mqtt.c) — dipakai untuk mengenali msgtype pada CSV Wireshark.
MSG_TYPE_INFO_STRINGS = {
    1: "Connect Command", 2: "Connect Ack", 3: "Publish Message",
    4: "Publish Ack", 5: "Publish Received", 6: "Publish Release",
    7: "Publish Complete", 8: "Subscribe Request", 9: "Subscribe Ack",
    10: "Unsubscribe Request", 11: "Unsubscribe Ack", 12: "Ping Request",
    13: "Ping Response", 14: "Disconnect Req", 15: "Authentication Exchange",
}

# Batas pengaman reassembly (mencegah memori membengkak pada file abnormal)
MAX_PENDING_BYTES = 4 * 1024 * 1024        # 4 MB per arah flow (kompat lama)
MAX_OOO_SEGMENTS = 4096                    # segmen out-of-order per arah flow
MAX_OPEN_PDUS = 65536                      # MSP aktif per arah flow
MAX_MSP_BYTES = 32 * 1024 * 1024           # ukuran PDU maksimum yang dibuffer
# Ambang OOO-vs-retransmisi bila iRTT tidak diketahui (packet-tcp.c: 3 ms)
OOO_THRESHOLD_NO_IRTT_S = 0.003


# ---------------------------------------------------------------------------
# 1. DISEKSI MQTT + REASSEMBLY PER FLOW (semantik Wireshark)
# ---------------------------------------------------------------------------
def dissect_mqtt_stream(buf):
    """Parse deret pesan MQTT dari buffer byte.

    Return (msgs, leftover):
      msgs    = list [(msgtype, flags, rem_len)] untuk pesan yang UTUH,
      leftover= byte sisa milik pesan yang belum selesai (atau byte tidak
                valid — dipakai pemanggil untuk memutus reassembly).
    """
    msgs = []
    i, n = 0, len(buf)
    while i < n:
        b0 = buf[i]
        mtype = (b0 >> 4) & 0x0F
        if mtype < 1 or mtype > 15:
            return msgs, buf[i:]           # bukan header MQTT valid → desync
        # Remaining length: varint maksimal 4 byte (aturan MQTT)
        rem, mult, lenb = 0, 1, 0
        ok = False
        for k in range(4):
            if i + 1 + k >= n:
                return msgs, buf[i:]       # header belum utuh di ujung buffer
            d = buf[i + 1 + k]
            rem += (d & 0x7F) * mult
            mult *= 128
            lenb += 1
            if not (d & 0x80):
                ok = True
                break
        if not ok:
            return msgs, buf[i:]           # varint tidak berhenti dalam 4 byte
        total = 1 + lenb + rem             # + 1 byte header pertama
        if i + total > n:
            return msgs, buf[i:]           # pesan belum selesai di segmen ini
        msgs.append((mtype, b0 & 0x0F, rem))
        i += total
    return msgs, b""


# ---------------------------------------------------------------------------
# 1b. MESIN REASSEMBLY SEMANTIK WIRESHARK (V14)
# ---------------------------------------------------------------------------
def _seq_lt(a, b):
    """Perbandingan nomor sekuens 32-bit tahan wrap (Wireshark LE_SEQ/GT_SEQ)."""
    d = (a - b) & 0xFFFFFFFF
    return d != 0 and d >= 0x80000000


def _seq_le(a, b):
    return a == b or _seq_lt(a, b)


def _seq_gt(a, b):
    return _seq_lt(b, a)


def _read_varint(buf, pos, maxlen=10):
    """Baca remaining-length varint seperti tvb_get_varint Wireshark
    (ENC_VARINT_PROTOBUF, FT_VARINT_MAX_LEN=10). get_mqtt_pdu_len TIDAK
    memvalidasi jenis pesan — PDU apa pun yang panjangnya terhitung akan
    didisect dan menandai frame sebagai MQTT.

    Return (msg_len, lenb) bila varint selesai dalam buffer, atau None bila
    buffer habis dengan continuation bit masih terpasang — pada Wireshark
    ini adalah BoundsError yang menghentikan dissect frame (kasus yang
    tidak pernah terjadi pada stream MQTT yang valid)."""
    n = len(buf)
    msg, mult, i = 0, 1, 0
    while i < maxlen:
        if pos + i >= n:
            return None
        d = buf[pos + i]
        msg += (d & 0x7F) * mult
        mult *= 128
        i += 1
        if not (d & 0x80):
            return msg, i
    return msg, i          # 10 byte penuh — Wireshark tetap memakai nilainya


def _pdu_msgs(buf):
    """Metadata satu PDU lengkap: [(msgtype, flags, rem_len)]. Jenis pesan
    tidak divalidasi — dissect_mqtt menandai kolom protokol MQTT SEBELUM
    memvalidasi apa pun, jadi PDU malformed pun lolos filter `mqtt`."""
    if not buf:
        return []
    hdr = _read_varint(buf, 1)
    if hdr is None:
        return []
    msg_len, _lenb = hdr
    b0 = buf[0]
    return [(b0 >> 4, b0 & 0x0F, msg_len)]


class _Msp(object):
    """Satu PDU MQTT yang belum selesai direassemble — setara struct
    tcp_multisegment_pdu pada packet-tcp.c. Buffer tumbuh sesuai data yang
    datang (tidak dialokasi penuh) agar PDU dgn rem_len mencurigakan tidak
    memboros memori; kelengkapan dihitung dari jumlah byte terisi."""

    __slots__ = ("seq", "nxtpdu", "size", "buf", "filled", "nfill", "last_frame")

    def __init__(self, seq, nxtpdu):
        self.seq = seq & 0xFFFFFFFF
        self.nxtpdu = None if nxtpdu is None else (nxtpdu & 0xFFFFFFFF)
        self.size = None if self.nxtpdu is None else ((self.nxtpdu - self.seq) & 0xFFFFFFFF)
        self.buf = bytearray()
        self.filled = bytearray()
        self.nfill = 0
        self.last_frame = None

    def _ensure(self, upto):
        if len(self.buf) < upto:
            grow = upto - len(self.buf)
            self.buf.extend(bytes(grow))
            self.filled.extend(bytes(grow))

    def put(self, off, data):
        """Simpan payload pada offset PDU. Byte yang sudah terisi tidak
        ditimpa (fragment_add Wireshark menoleransi duplikat/overlap)."""
        for i, b in enumerate(data):
            idx = off + i
            if self.size is not None and idx >= self.size:
                return
            if idx >= MAX_MSP_BYTES:
                return
            self._ensure(idx + 1)
            if not self.filled[idx]:
                self.buf[idx] = b
                self.filled[idx] = 1
                self.nfill += 1


class _FlowState(object):
    """State satu arah flow TCP — setara tcpd->fwd (packet-tcp.c)."""

    __slots__ = ("nextseq", "nextseq_time", "syn_time", "ts_first_rtt", "msps")

    def __init__(self):
        self.nextseq = None          # seq+len tertinggi yang pernah terlihat
        self.nextseq_time = 0.0      # waktu saat nextseq terakhir maju
        self.syn_time = None         # waktu SYN (untuk iRTT bila ada)
        self.ts_first_rtt = 0.0      # iRTT; 0 = tidak diketahui (ambang 3 ms)
        self.msps = []               # list _Msp (PDU belum selesai)


def _find_covering_msp(msps, seq):
    """MSP aktif yang mencakup seq (Wireshark: wmem_tree_lookup32_le pada
    multisegment_pdus + cek msp.seq <= seq < msp.nxtpdu). Untuk MSP tanpa
    panjang (header varint masih terpotong), MSP mencakup byte yang sudah
    terkumpul dan kelanjutan kontigunya (semantik DESEGMENT_ONE_MORE_SEGMENT)."""
    for m in msps:
        if m.nxtpdu is not None:
            if _seq_le(m.seq, seq) and _seq_lt(seq, m.nxtpdu):
                return m
        else:
            prov = (m.seq + len(m.buf)) & 0xFFFFFFFF
            if _seq_le(m.seq, seq) and (_seq_lt(seq, prov) or seq == prov):
                return m
    return None


def _parse_new_pdus(st, p, payload, seq, fno):
    """tcp_dissect_pdus mulai dari payload (PDU pertama berada tepat di awal).

    PDU lengkap -> dissect_mqtt dipanggil -> frame match (p["mqtt"]).
    PDU terpotong -> MSP baru (nxtpdu = seq + plen).
    Sisa < 2 byte (fixed_len tcp_dissect_pdus) -> DESEGMENT_ONE_MORE_SEGMENT
    (MSP tanpa panjang).
    Varint terpotong di ujung buffer -> BoundsError Wireshark -> dissect
    frame berhenti (match sebelum posisi ini tetap berlaku)."""
    pos = 0
    n = len(payload)
    while pos < n:
        if n - pos < 2:
            m = _Msp(seq + pos, None)
            m.put(0, payload[pos:])
            m.last_frame = fno
            if len(st.msps) < MAX_OPEN_PDUS:
                st.msps.append(m)
            return
        hdr = _read_varint(payload, pos + 1)
        if hdr is None:
            return                  # BoundsError -> dissect frame berhenti
        msg_len, lenb = hdr
        plen = 1 + lenb + msg_len
        if pos + plen <= n:
            msgs = _pdu_msgs(payload[pos:pos + plen])
            if msgs:
                p["mqtt"] = (p.get("mqtt") or []) + msgs
            pos += plen
        else:
            if len(st.msps) >= MAX_OPEN_PDUS:
                return
            m = _Msp(seq + pos, seq + pos + plen)
            m.put(0, payload[pos:])
            m.last_frame = fno
            st.msps.append(m)
            return


def attach_mqtt_reassembly(packets):
    """Tempelkan metadata MQTT ke packets (list dict pcap_reader, URUTAN
    CAPTURE) dengan semantik lengkap Wireshark: tcp_analyze_seq +
    desegment_tcp + tcp_dissect_pdus + dissect_mqtt (lihat docstring modul).

    Frame yang memuat >=1 PDU MQTT lengkap (langsung atau hasil reassembly)
    mendapat key "mqtt": [(msgtype, flags, rem_len), ...]. Frame lain tidak
    mendapat key tersebut (tidak lolos filter `mqtt`) — persis display
    filter Wireshark."""
    states = {}
    lastack = {}         # dir -> nilai ACK terakhir pada arah tersebut
    lastacktime = {}     # dir -> waktu frame yang membawa ACK tersebut
    try:
        for p in packets:
            t = p.get("_mqtt_tcp")
            if not t:
                continue
            d = t["dir"]
            rd = (d[1], d[0])
            st = states.get(d)
            if st is None:
                st = states[d] = _FlowState()
            time_s = p.get("time_s")
            if time_s is None:
                time_s = p.get("epoch") or 0.0
            fno = p.get("no")
            tflags = t.get("flags") or 0
            seq = t["seq"] & 0xFFFFFFFF
            payload = t.get("payload") or b""
            n = len(payload)
            end = (seq + n) & 0xFFFFFFFF

            # iRTT dari SYN -> SYN-ACK (ts_first_rtt Wireshark; 0 bila tanpa SYN)
            if (tflags & 0x02) and not (tflags & 0x10):
                if st.syn_time is None:
                    st.syn_time = time_s
            elif (tflags & 0x02) and (tflags & 0x10):
                rst = states.get(rd)
                if rst is not None and rst.syn_time is not None and rst.ts_first_rtt == 0.0:
                    rst.ts_first_rtt = max(0.0, time_s - rst.syn_time)

            if n:
                msp_cover = _find_covering_msp(st.msps, seq)
                skip = False

                # --- tcp_analyze_seq (packet-tcp.c) ---
                # 1) Spurious retransmission: data sudah ter-ACK penuh.
                rla = lastack.get(rd)
                if rla is not None and _seq_le(end, rla):
                    skip = True
                elif st.nextseq is not None and _seq_lt(seq, st.nextseq):
                    # 2) Retransmisi murni (kecuali zero-window probe dgn data).
                    if _seq_le(end, st.nextseq):
                        if not (n > 1 and st.nextseq == ((seq + 1) & 0xFFFFFFFF)):
                            skip = True
                    else:
                        # 3) Overlap + data baru: OOO bila cepat setelah ACK
                        #    terakhir, retransmisi generik bila lambat.
                        ltt = lastacktime.get(rd)
                        tt = max(0.0, (time_s - ltt) * 1e9) if ltt is not None else 0.0
                        thres = (st.ts_first_rtt * 1e9 if st.ts_first_rtt
                                 else OOO_THRESHOLD_NO_IRTT_S * 1e9)
                        if tt >= thres:
                            skip = True

                # Skip berbasis flag TCP dibatalkan bila MSP aktif mencakup
                # segmen ini (has_unfinished_msp, desegment_tcp packet-tcp.c).
                if skip and msp_cover is not None:
                    skip = False

                # 4) MSP exact-match: retransmisi yang seq-nya PERSIS awal PDU
                #    yang belum selesai -> SELURUH segmen diabaikan, byte
                #    tambahannya hilang, PDU tidak pernah selesai
                #    ("Retransmitted TCP segment data", packet-tcp.c).
                if (not skip and msp_cover is not None
                        and msp_cover.nxtpdu is not None
                        and msp_cover.seq == seq
                        and _seq_le(end, msp_cover.nxtpdu)
                        and msp_cover.last_frame != fno):
                    skip = True

                # nextseq = ujung tertinggi yang pernah terlihat (semua frame)
                if st.nextseq is None or _seq_gt(end, st.nextseq):
                    st.nextseq = end
                    st.nextseq_time = time_s

                if not skip:
                    # --- desegment_tcp + tcp_dissect_pdus ---
                    if msp_cover is not None:
                        m = msp_cover
                        off = (seq - m.seq) & 0xFFFFFFFF
                        m.put(off, payload)
                        m.last_frame = fno
                        if m.nxtpdu is None:
                            hdr = _read_varint(m.buf, 1)
                            if hdr is not None:
                                msg_len, lenb = hdr
                                plen = 1 + lenb + msg_len
                                if plen <= len(m.buf):
                                    m.nxtpdu = (m.seq + plen) & 0xFFFFFFFF
                                    m.size = plen
                        if m.nxtpdu is not None and m.nfill >= m.size:
                            msgs = _pdu_msgs(m.buf)
                            if msgs:
                                p["mqtt"] = (p.get("mqtt") or []) + msgs
                            rest = m.size - off
                            st.msps.remove(m)
                            if rest < n:
                                _parse_new_pdus(st, p, payload[rest:],
                                                (seq + rest) & 0xFFFFFFFF, fno)
                    else:
                        _parse_new_pdus(st, p, payload, seq, fno)

            # ACK arah ini disimpan SETELAH analisis frame (packet-tcp.c:3828)
            lastack[d] = t.get("ack")
            lastacktime[d] = time_s
    except Exception:
        # Reassembly tidak boleh membuat analisis gagal; tanpa metadata MQTT
        # frame hanya tidak lolos filter `mqtt` (tidak ada angka palsu).
        pass
    finally:
        # Bersihkan kunci bantu agar tidak bocor ke UI/export
        for p in packets:
            p.pop("_mqtt_tcp", None)


def attach_mqtt_csv(packets):
    """Mode CSV: tandai paket MQTT dari kolom Protocol + teks Info Wireshark.

    * Protocol kolom "MQTT"/"MQTTS"/"MQTT/TCP" (awalan MQTT) → paket MQTT.
    * msgtype diambil dari kata kunci Info persis Wireshark
      ("Publish Message", "Connect Command", "Ping Request", dst.).
      Satu baris CSV bisa memuat beberapa pesan (Info di-gabung koma).
    * Protocol MQTT tanpa kata kunci dikenali → tetap dihitung paket MQTT
      (lolos filter `mqtt`) tetapi tanpa msgtype (filter msgtype tidak cocok).
    """
    kw_lower = {k: v.lower() for k, v in MSG_TYPE_INFO_STRINGS.items()}
    for p in packets:
        proto = str(p.get("protocol") or "").strip().upper()
        if not proto.startswith("MQTT"):
            continue
        info = str(p.get("info") or "").lower()
        msgs = []
        for mt, kw in kw_lower.items():
            if kw in info:
                msgs.append((mt, 0, 0))
        if msgs:
            p["mqtt"] = msgs
        else:
            p["mqtt"] = [(None, 0, 0)]         # MQTT tanpa msgtype terbaca


# ---------------------------------------------------------------------------
# 2. PARSER FILTER GAYA WIRESHARK (subset mqtt.*)
# ---------------------------------------------------------------------------
class FilterError(ValueError):
    """Filter Wireshark MQTT tidak valid — pesan Indonesia siap tampil di UI."""


_FIELDS = {"mqtt.msgtype": "msgtype", "mqtt.qos": "qos",
           "mqtt.retain": "retain", "mqtt.dup": "dup"}
_TOKEN_RE = re.compile(
    r"\s*(\(|\)|&&|\|\||==|!=|>=|<=|>|<|\d+|[A-Za-z_][A-Za-z0-9_.]*)")

# Preset filter untuk dropdown UI (value = teks filter Wireshark)
FILTER_PRESETS = [
    {"value": "mqtt", "label": "mqtt — semua paket MQTT (default)"},
    {"value": "mqtt.msgtype == 3", "label": "mqtt.msgtype == 3 — hanya PUBLISH (pesan data)"},
    {"value": "mqtt.msgtype == 1 || mqtt.msgtype == 2",
     "label": "CONNECT + CONNACK (koneksi broker)"},
    {"value": "mqtt.msgtype == 12 || mqtt.msgtype == 13",
     "label": "PINGREQ + PINGRESP (keep-alive)"},
    {"value": "custom", "label": "Filter kustom (isikan sendiri)"},
]

DEFAULT_FILTER = "mqtt"


def _tokenize(text):
    toks = []
    pos = 0
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m:
            if text[pos:].strip() == "":
                break
            raise FilterError(
                f"Karakter tidak dikenal pada filter: '{text[pos:pos+10]}…'. "
                "Contoh filter yang benar: mqtt atau mqtt.msgtype == 3")
        pos = m.end()
        tok = m.group(1)
        toks.append(tok)
    return toks


class _Parser(object):
    """Recursive-descent parser → fungsi predikat msgs -> bool.

    Aturan evaluasi sama dengan Wireshark: field mqtt.msgtype (misalnya)
    ada pada paket bila SALAH SATU pesan MQTT dalam paket memuatnya, sehingga
    `mqtt.msgtype == 3` cocok bila ada minimal satu PUBLISH di paket itu.
    """

    def __init__(self, toks):
        self.toks = toks
        self.i = 0

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def next(self):
        t = self.peek()
        self.i += 1
        return t

    def parse(self):
        node = self.parse_or()
        if self.peek() is not None:
            raise FilterError(
                f"Filter memiliki sisa teks tidak terpakai: '{self.peek()}'. "
                "Periksa tanda kurung/operator. Contoh: mqtt.msgtype == 3")
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek() in ("||", "or", "OR", "Or"):
            self.next()
            right = self.parse_and()
            node = (lambda l, r: (lambda msgs: l(msgs) or r(msgs)))(node, right)
        return node

    def parse_and(self):
        node = self.parse_atom()
        while self.peek() in ("&&", "and", "AND", "And"):
            self.next()
            right = self.parse_atom()
            node = (lambda l, r: (lambda msgs: l(msgs) and r(msgs)))(node, right)
        return node

    def parse_atom(self):
        t = self.peek()
        if t == "(":
            self.next()
            node = self.parse_or()
            if self.peek() != ")":
                raise FilterError("Tanda kurung '(' tidak ditutup dengan ')'. "
                                  "Contoh: (mqtt.msgtype == 3) || (mqtt.qos == 1)")
            self.next()
            return node
        if t is None:
            raise FilterError("Filter berakhir tiba-tiba (ekspresi tidak lengkap). "
                              "Contoh filter: mqtt atau mqtt.msgtype == 3")
        low = t.lower()
        if low == "mqtt":
            self.next()
            return lambda msgs: bool(msgs)
        if t in _FIELDS:
            field = _FIELDS[t]
            self.next()
            op = self.peek()
            if op not in ("==", "!=", ">", "<", ">=", "<="):
                raise FilterError(
                    f"Field '{t}' memerlukan operator perbandingan "
                    "(==, !=, >, <, >=, <=). Contoh: {t} == 3")
            self.next()
            num = self.peek()
            if num is None or not re.fullmatch(r"\d+", str(num)):
                raise FilterError(
                    f"Nilai setelah operator pada '{t} …' harus angka "
                    f"(ditemukan: '{num}'). Contoh: {t} == 3")
            self.next()
            val = int(num)
            if field == "msgtype" and not (1 <= val <= 15):
                raise FilterError(
                    f"mqtt.msgtype bernilai 1–15 (ditemukan {val}). "
                    "Contoh: mqtt.msgtype == 3 untuk PUBLISH")
            if field == "qos" and not (0 <= val <= 2):
                raise FilterError(f"mqtt.qos bernilai 0–2 (ditemukan {val}).")
            if field in ("retain", "dup") and not (0 <= val <= 1):
                raise FilterError(f"mqtt.{field} bernilai 0 atau 1 (ditemukan {val}).")

            def getter(msg):
                # msg = (type, flags, rem_len); flags memuat dup/retain/qos
                mt, flags, _rem = msg
                if mt is None:
                    return None
                if field == "msgtype":
                    return mt
                if field == "qos":
                    return (flags >> 1) & 0x03
                if field == "retain":
                    return flags & 0x01
                if field == "dup":
                    return (flags >> 3) & 0x01
                return None

            if op == "==":
                return lambda msgs: any(getter(m) == val for m in msgs)
            if op == "!=":
                return lambda msgs: any(getter(m) != val for m in msgs)
            if op == ">":
                return lambda msgs: any(getter(m) > val for m in msgs if getter(m) is not None)
            if op == "<":
                return lambda msgs: any(getter(m) < val for m in msgs if getter(m) is not None)
            if op == ">=":
                return lambda msgs: any(getter(m) >= val for m in msgs if getter(m) is not None)
            if op == "<=":
                return lambda msgs: any(getter(m) <= val for m in msgs if getter(m) is not None)
            raise FilterError(f"Operator '{op}' tidak didukung.")  # tidak terjangkau
        raise FilterError(
            f"Filter '{t}' tidak dikenali. Field yang didukung: mqtt, "
            "mqtt.msgtype, mqtt.qos, mqtt.retain, mqtt.dup. Contoh: "
            "mqtt.msgtype == 3")


def normalize_filter(text):
    """Normalkan spasi filter untuk ditampilkan/dilaporkan."""
    return re.sub(r"\s+", " ", str(text or "")).strip()


def parse_filter(text):
    """Parse filter Wireshark MQTT. Return dict {pred, text, desc}.

    pred(msgs) -> bool  dengan msgs = p.get("mqtt") list pesan paket itu.
    Melempar FilterError (subclass ValueError) bila sintaks tidak valid.
    """
    norm = normalize_filter(text)
    if not norm:
        norm = DEFAULT_FILTER
    toks = _tokenize(norm)
    if not toks:
        raise FilterError(
            "Filter kosong. Gunakan 'mqtt' (semua paket MQTT) atau filter "
            "seperti 'mqtt.msgtype == 3'.")
    pred = _Parser(toks).parse()
    return {"pred": pred, "text": norm}


def describe_types(msgs):
    """Teks jenis pesan pada satu paket: 'PUBLISH', 'PINGREQ+PINGRESP', dst."""
    if not msgs:
        return ""
    seen = []
    for (mt, _fl, _rem) in msgs:
        name = MSG_TYPE_NAMES.get(mt) or "?"
        if name not in seen:
            seen.append(name)
    return "+".join(seen)


def filter_packets(packets, pred):
    """Return list paket yang lolos filter (p["mqtt"] ada dan pred cocok)."""
    out = []
    for p in packets:
        msgs = p.get("mqtt")
        if msgs and pred(msgs):
            out.append(p)
    return out
