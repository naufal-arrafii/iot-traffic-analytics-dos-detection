#!/usr/bin/env python3
"""Kalibrasi MINT berbasis mean + 3 standard deviation (Rodrigues et al., 2025).

Sumber: data/baseline_tshark_BASE.json dari PCAP asli, window rolling 15 detik.
PPS = paket jaringan/detik; BPS = byte frame/detik; payload kamera = byte pesan MQTT.
"""
import argparse
import json
import statistics
from detection import metrics_for
from pathlib import Path

METRICS = ("pps", "bps", "avg_pkt_size")


def _stat(values, k):
    if not values:
        raise ValueError("Tidak ada sampel BASE yang valid")
    mu = statistics.mean(values)
    sigma = statistics.stdev(values) if len(values) > 1 else 0.0
    return {"mean": round(mu, 4), "std": round(sigma, 4),
            "n_samples": len(values), "max_observed": round(max(values), 4),
            "threshold": round(mu + k*sigma, 4), "k": k}


def compute(json_paths, k=3.0):
    if not json_paths:
        raise ValueError("File baseline Tshark BASE diperlukan")
    if k <= 0:
        raise ValueError("Pengali standar deviasi harus positif")
    samples = {}
    sources = []
    duration = 0
    for path in json_paths:
        path = Path(path)
        with path.open(encoding="utf-8") as fh:
            item = json.load(fh)
        if item.get("schema") != "tshark-network-v2-payload-max" or item.get("scenario") != "BASE":
            raise ValueError(f"{path}: bukan baseline Tshark BASE yang valid. Rekam BASE ulang.")
        duration += int(item.get("duration_seconds", 0))
        sources.append(str(path))
        for ip, spec in item.get("devices", {}).items():
            samples.setdefault(ip, {m: [] for m in METRICS})
            for m in METRICS:
                samples[ip][m].extend(float(v) for v in spec.get(m, []))
    if duration < 30:
        raise ValueError("Rekaman BASE terlalu pendek (minimal 30 detik); disarankan 2-5 menit")
    registry_file = Path(__file__).resolve().parent.parent / "devices.json"
    with registry_file.open(encoding="utf-8") as fh:
        registry = json.load(fh)
    devices = {}
    for node in registry.get("nodes", []):
        ip = node["ip"]
        vals = samples.get(ip)
        required = metrics_for(ip)
        if not vals or any(not vals[m] for m in required):
            raise ValueError(f"BASE belum mencakup metrik yang diperlukan untuk {ip}. Ulangi rekaman BASE")
        devices[ip] = {"mac": node.get("mac", "-")}
        for m in required:
            stat = _stat(vals[m], k)
            if stat["threshold"] <= 0:
                raise ValueError(f"BASE {ip}: threshold {m} = 0. Pastikan sensor mengirim data saat BASE.")
            devices[ip][m] = stat
    global_thr = {m: round(max(d[m]["threshold"] for d in devices.values() if m in d), 4)
                  for m in METRICS if any(m in d for d in devices.values())}
    return {"generated": True, "metric_source": "tshark-network-v2-payload-max", "method": "mean_plus_3sigma",
            "reference": "Rodrigues et al., Sensors 2025, 25, 7476; DOI 10.3390/s25247476",
            "payload_method": "adaptasi PBL: mean+3sigma maksimum payload MQTT utuh per 15 detik, hanya ESP32-CAM",
            "detection_policy": "9_thresholds_4pps_4bps_1camera_payload",
            "source_baseline": sources, "n_windows": duration,
            "params": {"k": k, "cooldown_s": 30.0, "recovery_s": 15.0,
                       "metrics": {"pps": {"lookback": 3, "confirm": 2, "override": 5.0},
                                   "bps": {"lookback": 3, "confirm": 2, "override": 5.0},
                                   "avg_pkt_size": {"lookback": 1, "confirm": 1, "override": 3.0}}},
            "devices": devices, "global": global_thr}


def main():
    ap = argparse.ArgumentParser(description="Kalibrasi μ + 3σ berbasis BASE Tshark yang cocok dengan live")
    ap.add_argument("--baseline", nargs="+", required=True, help="data/baseline_tshark_BASE.json")
    ap.add_argument("--out", default="thresholds.json")
    ap.add_argument("--k", type=float, default=3.0)
    args = ap.parse_args()
    res = compute(args.baseline, args.k)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2)
    for ip, node in res["devices"].items():
        print(ip, {m: node[m]["threshold"] for m in metrics_for(ip)})


if __name__ == "__main__":
    main()
