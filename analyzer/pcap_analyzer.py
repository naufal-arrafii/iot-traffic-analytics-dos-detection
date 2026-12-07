#!/usr/bin/env python3
"""Analisis PCAP jaringan asli (tshark) ke CSV window 1 detik.

Kolom CSV MINT lama tetap tersedia untuk kompatibilitas dashboard,
plot_compare, kalibrasi threshold dan penggunaan yang sudah berjalan.
Kolom statistik jaringan ditambahkan tanpa mengubah pipeline InfluxDB/Grafana.
"""
import argparse
import csv
import os
import json
import re
import subprocess
from collections import defaultdict

from tshark_io import resolve_tshark, _msgtype
from detection import ThresholdEngine
import pandas as pd

import time
from detection import metric_enabled

EXTRA_COLS = ["waktu", "kondisi_traffic", "keterangan_anomali"]
METRICS = (("pps", "n_publish"), ("bps", "bytes"),
           ("avg_pkt_size", "avg_pkt_size"))


def format_waktu(ts):
    return time.strftime("%d-%m-%Y %H:%M:%S", time.localtime(float(ts)))


def read_thresholds(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def classify(row, thresholds):
    """ANOMALI/NORMAL/TIDAK_DIKETAHUI dari tiga metrik dan batas saat diekspor."""
    if not thresholds:
        return "TIDAK_DIKETAHUI"
    device = str(row.get("device", ""))
    dev_cfg = thresholds.get("devices", {}).get(device, {})
    global_cfg = thresholds.get("global", {})
    available = False
    for metric, column in METRICS:
        if not metric_enabled(device, metric):
            continue
        entry = dev_cfg.get(metric)
        limit = entry.get("threshold") if isinstance(entry, dict) else entry
        if limit is None:
            limit = global_cfg.get(metric)
        try:
            limit = float(limit)
            value = float(row.get(column) or 0)
        except (ValueError, TypeError):
            continue
        if limit <= 0:
            continue
        available = True
        if value > limit:
            return "ANOMALI"
    return "NORMAL" if available else "TIDAK_DIKETAHUI"


def _exceeded_description(names):
    if not names:
        return "ALERT aktif"
    if len(names) == 1:
        text = names[0]
    elif len(names) == 2:
        text = " dan ".join(names)
    else:
        text = ", ".join(names[:-1]) + ", dan " + names[-1]
    return text + " melebihi threshold"


def explain(row, thresholds):
    """Penjelasan per-window berdasarkan metrik dan ambang yang sama dengan classify()."""
    if not thresholds:
        return "Threshold belum tersedia; kondisi traffic tidak dapat ditentukan"
    device = str(row.get("device", ""))
    dev_cfg = thresholds.get("devices", {}).get(device, {})
    global_cfg = thresholds.get("global", {})
    names = {"pps": "PPS", "bps": "BPS", "avg_pkt_size": "Payload"}
    exceeded = []
    has_limit = False
    for metric, column in METRICS:
        if not metric_enabled(device, metric):
            continue
        entry = dev_cfg.get(metric)
        limit = entry.get("threshold") if isinstance(entry, dict) else entry
        if limit is None:
            limit = global_cfg.get(metric)
        try:
            limit = float(limit)
            value = float(row.get(column) or 0)
        except (ValueError, TypeError):
            continue
        if limit <= 0:
            continue
        has_limit = True
        if value > limit:
            exceeded.append(names[metric])
    if exceeded:
        return _exceeded_description(exceeded)
    if has_limit:
        return "Tidak ada metrik yang melebihi threshold"
    return "Threshold valid belum tersedia; kondisi traffic tidak dapat ditentukan"


def enrich(row, thresholds):
    return {"waktu": format_waktu(row["ts"]),
            "kondisi_traffic": classify(row, thresholds),
            "keterangan_anomali": explain(row, thresholds)}


from collections import deque

SOURCE = "tshark-network-v2-payload-max"

def metric_row(row):
    r = dict(row)
    # Nama internal lama dipertahankan demi kompatibilitas Output/Grafana.
    r["n_publish"] = r["packet_count"]
    r["bytes"] = r["byte_count"]
    pn = r.get("payload_count", 0)
    r["avg_pkt_size"] = int(r.get("payload_max", 0)) if pn else 0
    return r

def zero_row(sec, ip, mac="-"):
    return {"ts": sec, "device": ip, "mac": mac, "n_publish": 0, "bytes": 0,
            "avg_pkt_size": 0, "payload_count": 0, "payload_bytes": 0, "payload_max": 0,
            "n_connect": 0, "topics": 0, "retrans": 0, "topic_last": "-"}

def baseline(rows, nodes, begin, end):
    """Kalibrasi nilai rolling 15 detik, bukan sampel detik aktif saja."""
    out = {"schema": SOURCE, "scenario": "BASE", "duration_seconds": end-begin, "devices": {}}
    for node in nodes:
        ip = node["ip"]
        h = deque(maxlen=15)
        vals = {"pps": [], "bps": [], "avg_pkt_size": []}
        observed = False
        for sec in range(begin, end):
            r = rows.get((sec, ip))
            observed |= bool(r and r.get("packet_count"))
            r = r or zero_row(sec, ip)
            h.append((r.get("packet_count", 0), r.get("byte_count", 0), r.get("payload_count", 0), r.get("payload_max", 0)))
            if len(h) < 15: continue
            n,b,pn,pb = map(sum, zip(*h))
            vals["pps"].append(round(n/15, 2))
            vals["bps"].append(int(b/15))
            if pn: vals["avg_pkt_size"].append(max(x[3] for x in h))
        if not observed: raise ValueError(f"Tidak ada paket node {ip} pada BASE")
        out["devices"][ip] = vals
    return out


def calibrated_for_export(thresholds, devices):
    """A binary detection dataset requires a calibrated limit for each metric."""
    if not thresholds or thresholds.get("metric_source") != SOURCE:
        return False
    ips = [ip for ip in devices if ip]
    if not ips:
        return False
    engine = ThresholdEngine(thresholds, thresholds.get("params"))
    return all((engine.threshold_for(ip, m) or 0) > 0
               for ip in ips for m, _ in METRICS if metric_enabled(ip, m))


def label_session(windows, thresholds, devices, begin, finish):
    """Return {(second, ip): (label, description)} for a recorded Tshark session.

    windows: captured packet rows, keyed by second and device.
    begin/finish: epoch seconds inclusive. No extra observations are invented.
    """
    engine = ThresholdEngine(thresholds, thresholds.get("params"))
    ips = [ip for ip in devices if ip]
    result = {}
    if not thresholds or not thresholds.get("devices"):
        return result
    for sec in range(int(begin), int(finish) + 1):
        for ip in ips:
            w = windows.get(sec, {}).get(ip)
            row = metric_row(w) if w else zero_row(sec, ip)
            engine.update_window(sec, ip, row.get("mac", "-"), row)
            status, active = engine.window_status(ip, sec)
            if status == "TIDAK_DIKETAHUI":
                missing = any((engine.threshold_for(ip, m) or 0) <= 0 for m in ("pps", "bps", "avg_pkt_size") if metric_enabled(ip, m))
                reason = "Threshold belum tersedia" if missing else "Window awal sesi belum mencapai 15 detik"
                result[(sec, ip)] = (status, reason)
                continue
            if status == "OK":
                result[(sec, ip)] = ("NORMAL", "Tidak ada metrik yang melebihi threshold")
                continue
            names = {"pps": "PPS", "bps": "BPS", "avg_pkt_size": "Payload"}
            details = [names[m] for m in ("pps", "bps", "avg_pkt_size") if m in active]
            result[(sec, ip)] = ("ANOMALI", _exceeded_description(details))
    return result


# Semua paket IP yang ditangkap dihitung, tidak hanya frame MQTT PUBLISH.
FIELDS = ("frame.time_epoch", "frame.len", "ip.src", "ip.dst", "eth.src",
          "tcp.stream", "mqtt.msgtype", "mqtt.topic",
          "tcp.analysis.retransmission", "_ws.col.Protocol", "tcp.srcport", "tcp.dstport", "mqtt.msg", "eth.dst", "mqtt.len", "mqtt.qos", "tcp.seq_raw", "tcp.payload")
OLD_COLS = ["label", "device", "mac", "n_publish", "n_connect",
            "bytes", "avg_pkt_size", "topics", "retrans", "topic_last"]
EXTRA_COLS = ["waktu", "kondisi_traffic", "keterangan_anomali"]
# Kolom ts tetap digunakan secara internal, hanya tidak diekspor.
COLS_WAKTU_FIRST = True
NETWORK_COLS = ["ground_truth_label", "packet_count", "byte_count", "packet_rate_pps",
                "byte_rate_Bps", "connection_count", "tcp_frames", "mqtt_frames",
                "tcp_only_frames", "udp_frames", "icmp_frames", "other_frames",
                "mqtt_publish_count", "mqtt_connect_count"]
# Format dataset publik: 13 kolom termasuk MAC dan topic; statistik rinci tetap tersedia internal.
COLS = ["waktu", "device", "mac_address", "scenario", "packet_count", "byte_count",
        "packet_rate", "connection_count", "protocol", "topic", "payload_size", "kondisi_traffic",
        "keterangan_anomali"]


def export_row(row):
    """13 kolom CSV; protocol=MQTT menandai layanan port 1883, bukan setiap frame PUBLISH.

    Paket PCAP digunakan untuk grafik/threshold.
    Jangan mengubah pesan MQTT menjadi angka paket IP fiktif.
    """
    r = dict(row)
    pcap_available = r.get("packet_count") not in (None, "")
    if pcap_available:
        n = int(float(r.get("packet_count") or 0))
        b = int(float(r.get("byte_count") or 0))
        conn = r.get("connection_count", "")
        # TCP adalah transport MQTT; termasuk handshake dan ACK, tidak
        # dipisahkan sebagai kategori 'serangan' tersendiri.
        proto = "MQTT" if n else ""
        explanation = r.get("keterangan_anomali", "")
        if not n:
            explanation += ("; " if explanation else "") + (
                "0 paket teramati untuk node ini pada interface tshark dalam detik tersebut; "
                "tidak ada estimasi paket dari MQTT")
    else:
        n = b = conn = ""  # paket IP tidak dapat diukur dari MQTT subscribe
        proto = ""
        explanation = r.get("keterangan_anomali", "")
        explanation += ("; " if explanation else "") + (
            "Jumlah paket/byte jaringan tidak tersedia: tshark belum menangkap "
            "paket dari perangkat ini. Deteksi jaringan tidak tersedia.")
    return {"waktu": r.get("waktu") or format_waktu(r["ts"]),
            "device": r.get("device", ""),
            "scenario": r.get("scenario") or r.get("label", "-"),
            "packet_count": n, "byte_count": b,
            "packet_rate": n,  # window tepat satu detik
            "connection_count": conn, "protocol": proto,
            "mac_address": r.get("mac") if r.get("mac") not in (None, "-") else "",
            "topic": r.get("topic_last") if r.get("topic_last") not in (None, "-") else "",
            "payload_size": int(r.get("payload_max", 0)) if pcap_available and r.get("payload_count", 0) else "",
            "kondisi_traffic": r.get("kondisi_traffic", "TIDAK_DIKETAHUI"),
            "keterangan_anomali": explanation}


def ground_truth(label):
    return {"BASE": "NORMAL", "S1": "ANOMALI", "S2": "ANOMALI", "S3": "ANOMALI",
            "S4": "ANOMALI"}.get(str(label).upper(), "TIDAK_DIKETAHUI")


class CameraPayloadReader:
    """Read complete MQTT 3.1.1 camera PUBLISH PDUs from captured TCP bytes.

    Independent of dissector MQTT state; one instance per capture. Packet and
    byte counters still use the original Tshark frames. Bounded buffers and
    TCP sequence deduplication avoid inventing samples on incomplete captures.
    """
    MAX = 1024 * 1024
    TOPIC = b"iot/kamera"
    MARKER = len(TOPIC).to_bytes(2, "big") + TOPIC

    def __init__(self, nodes=None, broker=None):
        if nodes is None or broker is None:
            nodes, broker = _node_registry()
        self.ips = {ip for ip, node in nodes.items() if node.get("topic") == self.TOPIC.decode()}
        self.broker = broker
        self.flows = {}

    def applies(self, src, dst, port):
        return src in self.ips and dst == self.broker and port == "1883"

    def _messages(self, buf):
        sizes = []
        marker = self.MARKER
        while True:
            j = buf.find(marker)
            if j < 0:
                if len(buf) > len(marker) + 5:
                    del buf[:-(len(marker) + 5)]
                break
            candidate = None
            for k in range(max(0, j - 5), j - 1):
                flag = buf[k]
                q = (flag >> 1) & 3
                if flag >> 4 != 3 or q == 3 or (q == 0 and flag & 8):
                    continue
                remaining = 0
                for i in range(k + 1, j):
                    digit = buf[i]
                    remaining += (digit & 127) << (7 * (i - k - 1))
                    if digit & 128:
                        continue
                    if i == j - 1 and (i == k + 1 or digit != 0):
                        n = remaining - len(marker) - (2 if q else 0)
                        if 0 < n <= self.MAX and remaining <= self.MAX + len(marker) + 2:
                            candidate = (k, j + remaining, n)
                    break
                if candidate:
                    break
            if candidate is None:
                del buf[:j + len(marker)]
                continue
            k, end, n = candidate
            if end > len(buf):
                # Header is known; keep all bytes until the message completes.
                if k:
                    del buf[:k]
                break
            sizes.append((self.TOPIC.decode(), n))
            del buf[:end]
        return sizes

    def feed(self, stream, seq, raw, ts):
        if not stream or not raw or len(raw) > self.MAX:
            return []
        if stream not in self.flows:
            if len(self.flows) >= 32:
                self.flows.pop(next(iter(self.flows)))
            self.flows[stream] = [seq, bytearray(), {}, ts]
        state = self.flows[stream]
        expected, buf, pending, last = state
        # Unwrap 32-bit TCP sequence number relative to the current position.
        seq = expected + ((seq - expected + 2**31) % 2**32 - 2**31)
        if seq + len(raw) <= expected:
            return []
        if seq > expected and (seq - expected > self.MAX or ts - last > 20):
            # Capture gap cannot be filled: never count the unfinished PDU.
            expected = seq
            buf.clear()
            pending.clear()
        if seq > expected:
            old = pending.get(seq, b"")
            if len(raw) > len(old):
                pending[seq] = raw
            if len(pending) > 512 or sum(map(len, pending.values())) > self.MAX:
                pending.clear()
                buf.clear()
                expected = seq
            else:
                return []
        buf.extend(raw[expected - seq:])
        expected = seq + len(raw)
        while pending:
            k = min(pending)
            if k > expected:
                break
            data = pending.pop(k)
            if k + len(data) > expected:
                buf.extend(data[expected - k:])
                expected = k + len(data)
        state[0], state[3] = expected, ts
        sizes = self._messages(buf)
        if len(buf) > self.MAX + 32:
            buf.clear()
        return sizes


def parse_fields(line, camera_reader=None):
    parts = line.rstrip("\r\n").split("\t")
    parts += [""] * (len(FIELDS) - len(parts))
    # Occurrence=a preserves several MQTT PDUs in one TCP frame. Other
    # fields use their first value (same IP/TCP accounting as before).
    for i in range(len(FIELDS)):
        if i not in (6, 7, 12, 14, 15):
            parts[i] = parts[i].split(",", 1)[0]
    msgtypes = [_msgtype(x) for x in parts[6].split(",")]
    # Only complete, attributable PUBLISH payloads. tshark field lists are
    # ambiguous when a PDU has an absent field; skip those rather than guess.
    publishes = [i for i, m in enumerate(msgtypes) if m == 3]
    topics = parts[7].split(",") if parts[7] else []
    payloads = parts[12].split(",") if parts[12] else []
    lengths = parts[14].split(",") if parts[14] else []
    qos = parts[15].split(",") if parts[15] else []
    def aligned(items):
        if len(items) == len(msgtypes):
            return [items[i] for i in publishes]
        if len(items) == len(publishes):
            return items
        return []
    sizes = []
    publish_topics = aligned(topics)
    publish_payloads = aligned(payloads)
    # Per-PDU fields can be omitted by tshark for control messages. Only
    # accept mappings with unambiguous cardinality and exact byte length.
    if publishes and len(publish_topics) == len(publish_payloads) == len(publishes):
        for topic, raw, length, q in zip(publish_topics, publish_payloads, aligned(lengths), aligned(qos)):
            raw = raw.replace(":", "").strip()
            try:
                q = int(q, 0)
                expected = int(length, 0) - 2 - len(topic.encode("utf-8")) - (2 if q else 0)
            except (ValueError, TypeError):
                continue
            if q in (0, 1, 2) and expected > 0 and len(raw) == 2 * expected and re.fullmatch(r"[0-9a-fA-F]+", raw):
                sizes.append((topic, expected))
    try:
        ts = int(float(parts[0]))
        size = int(parts[1])
    except (ValueError, IndexError):
        return None
    ip = parts[2].strip()
    if not ip:
        return None
    if "1883" not in (parts[10].strip(), parts[11].strip()):
        return None
    camera_reassembled = bool(camera_reader and camera_reader.applies(ip, parts[3].strip(), parts[11].strip()))
    if camera_reassembled:
        # Do not combine dissector payloads with reconstructed payloads: a
        # message may appear in both, but must only be counted once.
        sizes = []
        try:
            raw = bytes.fromhex(parts[17].replace(":", ""))
            if raw:
                sizes = camera_reader.feed(parts[5], int(parts[16]), raw, ts)
        except (ValueError, TypeError):
            pass
    if camera_reassembled and sizes and 3 not in msgtypes:
        msgtypes.append(3)
    return {"ts": ts, "size": size, "ip": ip, "dst": parts[3].strip(),
            "mac": parts[4].strip(), "dst_mac": parts[13].strip(), "stream": parts[5].strip(),
            "msgtype": 3 if 3 in msgtypes else next((m for m in msgtypes if m is not None), None),
            "publish_count": msgtypes.count(3), "connect_count": msgtypes.count(1), "topic": parts[7].split(",")[-1].strip(),
            "retrans": bool(parts[8].strip()),
            "protocol": parts[9].strip().upper(),
            "payload_size": sum(n for _, n in sizes), "payload_count": len(sizes), "payload_messages": sizes, "camera_reassembled": camera_reassembled}


def iter_packets(pcap):
    exe = resolve_tshark()
    if not exe:
        raise FileNotFoundError("tshark diperlukan untuk analisis PCAP asli")
    cmd = [exe, "-r", str(pcap), "-n", "-o", "tcp.desegment_tcp_streams:TRUE", "-o", "mqtt.default_version:v311", "-T", "fields"]
    for field in FIELDS:
        cmd.extend(("-e", field))
    cmd += ["-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, encoding="utf-8", errors="replace")
    try:
        output, err = proc.communicate(timeout=180)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise RuntimeError("Analisis PCAP melebihi batas waktu; CSV tidak dibuat dari estimasi MQTT")
    if proc.returncode:
        raise RuntimeError(f"tshark gagal (exit {proc.returncode}): {err[-1000:]}")
    camera_reader = CameraPayloadReader()
    for line in output.splitlines():
        packet = parse_fields(line, camera_reader)
        if packet:
            yield packet


def _node_registry():
    """Node nyata adalah daftar eksplisit dalam devices.json, bukan IP broker."""
    path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "devices.json")
    try:
        with open(path, encoding="utf-8") as handle:
            cfg = json.load(handle)
        return {n["ip"]: n for n in cfg.get("nodes", []) if n.get("ip")}, cfg.get("broker_ip", "")
    except (OSError, ValueError, KeyError):
        return {}, ""


def aggregate(packets, label="-", nodes=None, broker_ip=None):
    groups = defaultdict(lambda: {"mac": "-", "n_publish": 0, "n_connect": 0,
         "bytes": 0, "topics": set(), "retrans": 0, "topic_last": "-",
         "packet_count": 0, "byte_count": 0, "streams": set(),
         "payload_bytes": 0, "payload_count": 0, "payload_max": 0,
         "tcp_frames": 0, "mqtt_frames": 0, "udp_frames": 0,
         "icmp_frames": 0, "other_frames": 0})
    if nodes is None or broker_ip is None:
        known_nodes, known_broker = _node_registry()
        nodes = known_nodes if nodes is None else nodes
        broker_ip = known_broker if broker_ip is None else broker_ip
    # Aggregate measured frame statistics in bounded Pandas batches. Metadata
    # (last observed MAC/topic and distinct stream/topic IDs) retains original semantics.
    numeric = ("packet_count", "byte_count", "tcp_frames", "udp_frames", "icmp_frames", "other_frames", "mqtt_frames", "n_publish", "bytes", "payload_bytes", "payload_count", "n_connect", "retrans")
    batch = []
    def flush():
        if not batch:
            return
        df = pd.DataFrame.from_records(batch, columns=("ts", "device", *numeric))
        for item in df.groupby(["ts", "device"], sort=False)[list(numeric)].sum().itertuples():
            d = groups[item.Index]
            for key, value in zip(numeric, item[1:]):
                d[key] += int(value)
        batch.clear()
    for pkt in packets:
        src, dst = pkt["ip"], pkt.get("dst", "")
        # Capture port 1883 contains both directions: ESP32 -> broker and
        # broker -> ESP32. Attribute both to the ESP32, never to the broker.
        if src in nodes and dst == broker_ip:
            dev = src
            uplink = True
        elif src == broker_ip and dst in nodes:
            dev = dst
            uplink = False
        else:
            # Do not silently classify a broker/PC/unknown IP as an ESP32.
            continue
        d = groups[(pkt["ts"], dev)]
        if uplink and pkt.get("mac"):
            d["mac"] = pkt["mac"]
        elif not uplink and pkt.get("dst_mac") and d["mac"] == "-":
            d["mac"] = pkt["dst_mac"]
        proto = pkt["protocol"]
        is_tcp = bool(pkt["stream"]) or proto in ("TCP", "MQTT", "MQTT-SN")
        is_udp = not is_tcp and proto in ("UDP", "DNS", "MDNS", "SSDP")
        is_icmp = not is_tcp and not is_udp and proto in ("ICMP", "ICMPV6")
        if pkt["stream"]:
            d["streams"].add(pkt["stream"])
        publish = uplink and pkt["msgtype"] == 3
        # Use exact registered data topic; status/control messages are not telemetry.
        sizes = [n for topic, n in pkt.get("payload_messages", []) if topic == nodes[dev].get("topic")] if publish and (not pkt["retrans"] or pkt.get("camera_reassembled")) else []
        if sizes:
            d["payload_max"] = max(d["payload_max"], max(sizes))
        if publish and pkt["topic"]:
            d["topics"].add(pkt["topic"])
            d["topic_last"] = pkt["topic"]
        batch.append((pkt["ts"], dev, 1, pkt["size"], int(is_tcp), int(is_udp),
                      int(is_icmp), int(not (is_tcp or is_udp or is_icmp)),
                      int(pkt["msgtype"] is not None), pkt.get("publish_count", 1) if publish else 0,
                      pkt["size"] if publish else 0, sum(sizes),
                      len(sizes),
                      pkt.get("connect_count", int(pkt["msgtype"] == 1)) if uplink else 0,
                      int(bool(pkt["retrans"]))))
        if len(batch) >= 8192:
            flush()
    flush()
    for (sec, ip), d in sorted(groups.items()):
        n = d["n_publish"]
        if d["topic_last"] == "-":
            d["topic_last"] = nodes.get(ip, {}).get("topic", "-")
        yield {"ts": sec, "label": label, "device": ip, "mac": d["mac"],
               "n_publish": n, "n_connect": d["n_connect"],
               "bytes": d["bytes"], "avg_pkt_size": d["payload_max"],
               "topics": len(d["topics"]), "retrans": d["retrans"],
               "topic_last": d["topic_last"], "ground_truth_label": ground_truth(label),
               "packet_count": d["packet_count"], "byte_count": d["byte_count"],
               "payload_bytes": d["payload_bytes"], "payload_count": d["payload_count"], "payload_max": d["payload_max"],
               "packet_rate_pps": d["packet_count"], "byte_rate_Bps": d["byte_count"],
               "connection_count": len(d["streams"]), "tcp_frames": d["tcp_frames"],
               "mqtt_frames": d["mqtt_frames"],
               "tcp_only_frames": max(0, d["tcp_frames"] - d["mqtt_frames"]),
               "udp_frames": d["udp_frames"], "icmp_frames": d["icmp_frames"],
               "other_frames": d["other_frames"],
               "mqtt_publish_count": n, "mqtt_connect_count": d["n_connect"]}


def analyze(pcap, label="-"):
    return aggregate(iter_packets(pcap), label)


def enrich_row(row, thresholds):
    r = dict(row)
    # PCAP-only cannot reproduce subscriber MQTT payload timing/detection.
    # Network statistics remain authentic; do not invent NORMAL/ANOMALI.
    r["waktu"] = format_waktu(r["ts"])
    r["kondisi_traffic"] = "TIDAK_DIKETAHUI"
    r["keterangan_anomali"] = (
        "Label detektor memerlukan data subscriber MQTT sesi yang sejalan waktu; "
        "PCAP sendiri hanya memverifikasi statistik jaringan")
    return r


def main():
    ap = argparse.ArgumentParser(description="Analisis paket PCAP dan dataset CSV per detik")
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--label", default="-")
    args = ap.parse_args()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    thresholds = read_thresholds(os.path.join(root, "thresholds.json"))
    if thresholds.get("metric_source") != SOURCE:
        thresholds = {}
    rows = list(analyze(args.pcap, args.label))
    if rows:
        windows = defaultdict(dict)
        for r in rows:
            windows[r["ts"]][r["device"]] = r
        devices = _node_registry()[0]
        labels = label_session(windows, thresholds, devices, min(windows) + 1, max(windows) - 1)
        for r in rows:
            r["kondisi_traffic"], r["keterangan_anomali"] = labels.get((r["ts"], r["device"]), ("TIDAK_DIKETAHUI", "Threshold belum tersedia"))
        if calibrated_for_export(thresholds, devices):
            total = len(rows)
            rows = [r for r in rows if r["kondisi_traffic"] in ("NORMAL", "ANOMALI")]
            print(f"{total-len(rows)} baris tanpa evaluasi lengkap tidak diekspor; PCAP asli tetap utuh.")
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=COLS, extrasaction="ignore")
        w.writeheader()
        w.writerows(export_row(r) for r in rows)
    print(f"Selesai: {len(rows)} baris -> {args.out} (label={args.label})")
    if not rows:
        print("PERINGATAN: PCAP tidak berisi paket IP; periksa interface tshark")


if __name__ == "__main__":
    main()
