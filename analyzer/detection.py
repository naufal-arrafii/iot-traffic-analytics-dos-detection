#!/usr/bin/env python3
"""MINT - Mesin deteksi anomali berbasis threshold (Spesifikasi Teknis Bab 5).

Aturan deteksi:
  * threshold per perangkat per metrik : mean + 3 * standard deviation (dari baseline)
  * 2-of-3      : >= confirm dari lookback window terakhir di atas threshold -> ALERT
  * override Nx : satu window >= N x threshold -> ALERT langsung (tanpa menunggu 2-of-3)
  * recovery    : status ALERT kembali OK setelah recovery_s detik tanpa window tinggi
  * cooldown    : notifikasi duplikat ALERT per (perangkat, metrik) ditekan cooldown_s detik

Metrik yang dievaluasi (jendela 15 detik, sama dengan Grafik/Grafana):
  pps          -> rata-rata paket jaringan/detik sepanjang 15 detik
  bps          -> rata-rata byte frame jaringan/detik sepanjang 15 detik
  avg_pkt_size -> maksimum byte pesan MQTT utuh di jendela 15 detik (kamera/S3)
"""
import json
import time
from collections import deque
from pathlib import Path


def _load_camera_ips():
    try:
        registry = json.loads((Path(__file__).resolve().parent.parent / "devices.json").read_text(encoding="utf-8"))
        return frozenset(n["ip"] for n in registry.get("nodes", [])
                         if "CAM" in str(n.get("sensor", "")).upper() or "CAM" in str(n.get("name", "")).upper())
    except (OSError, ValueError, KeyError):
        return frozenset()


CAMERA_IPS = _load_camera_ips()

def metric_enabled(device, metric):
    return metric in ("pps", "bps") or (metric == "avg_pkt_size" and device in CAMERA_IPS)


def metrics_for(device):
    return tuple(m for m in ("pps", "bps", "avg_pkt_size") if metric_enabled(device, m))

# Parameter default; dapat ditimpa oleh thresholds.json hasil threshold_baseline.py
DEFAULT_PARAMS = {
    "k": 3.0,
    "cooldown_s": 30.0,
    "recovery_s": 15.0,
    "metrics": {
        "pps":          {"lookback": 3, "confirm": 2, "override": 5.0},
        "bps":          {"lookback": 3, "confirm": 2, "override": 5.0},
        # Ukuran payload = sinyal bersih -> 1 window cukup, override lebih rendah
        "avg_pkt_size": {"lookback": 1, "confirm": 1, "override": 3.0},
    },
}

METRIC_TYPE = {
    "pps": "PACKET-RATE-SPIKE",
    "bps": "TRAFFIC-SPIKE",
    "avg_pkt_size": "OVERSIZED-PAYLOAD",
}


def _hint(metric, ratio):
    """Perkiraan skenario untuk ditampilkan di dashboard (indikatif, bukan diagnosis)."""
    if metric == "avg_pkt_size":
        return "indikasi S3 (payload abnormal)"
    if metric == "bps":
        return "indikasi S1/S3 (volume traffic)"
    if ratio >= 5:
        return "indikasi S1-L3/S2 (flooding ekstrem)"
    return "indikasi S1/S4 (flooding)"


class _MetricState:
    """State satu (perangkat, metrik): ring buffer + status + cooldown."""

    def __init__(self, params):
        p = params
        self.lookback = p["lookback"]
        self.confirm = p["confirm"]
        self.override = p["override"]
        self.ring = deque(maxlen=self.lookback)
        self.status = "OK"
        self.last_high_ts = None
        self.last_alert_notified = None
        self.alert_since = None

    def update(self, ts, value, threshold):
        """Kembalikan event dict bila terjadi ALERT/RECOVERY, selain itu None."""
        if threshold is None or threshold <= 0:
            return None
        high = value > threshold
        ratio = value / threshold
        ev = None
        self.ring.append(high)

        triggered = False
        if ratio >= self.override:                       # override: langsung ALERT
            triggered = True
        elif sum(self.ring) >= self.confirm:             # aturan 2-of-3
            triggered = True

        if triggered:
            self.last_high_ts = ts
            if self.status != "ALERT":                   # transisi OK -> ALERT
                self.status = "ALERT"
                self.alert_since = ts
                ev = ("ALERT", ratio)
            # bila sudah ALERT: tidak ada event baru (cukup satu event per episode)
        elif high:
            self.last_high_ts = ts
        # bila tidak tinggi dan sedang ALERT: recovery dicek oleh update_window()
        return ev

    def maybe_recover(self, ts, recovery_s):
        """ALERT -> OK bila sudah recovery_s detik tanpa window tinggi."""
        if (self.status == "ALERT" and self.last_high_ts is not None
                and (ts - self.last_high_ts) >= recovery_s):
            self.status = "OK"
            self.alert_since = None
            self.ring.clear()
            return True
        return False


class ThresholdEngine:
    """Evaluasi window per detik terhadap threshold; memancarkan event ALERT/RECOVERY."""

    def __init__(self, thresholds=None, params=None):
        self.thresholds = thresholds or {"global": {}}
        self.params = json.loads(json.dumps(DEFAULT_PARAMS))  # deep copy
        if params:
            self.params.update(params)
        self._states = {}       # (device, metric) -> _MetricState
        self._macs = {}
        self.events = []        # riwayat event di memori (dashboard memakai alerts.jsonl)
        self._history = {}      # per-IP: detik, jumlah PUBLISH, total byte
        self._first_seen = {}
        self._evaluated = {}    # nilai aktual yang dievaluasi (selaras Grafik 15s)

    # ------------------------------------------------------------------ util
    def _state(self, device, metric):
        key = (device, metric)
        if key not in self._states:
            self._states[key] = _MetricState(self.params["metrics"][metric])
        return self._states[key]

    def threshold_for(self, device, metric):
        if not metric_enabled(device, metric):
            return None
        dev = self.thresholds.get("devices", {}).get(device, {})
        if metric in dev:
            return dev[metric]["threshold"]
        return self.thresholds.get("global", {}).get(metric)

    def reload_thresholds(self, thresholds):
        """Ganti threshold secara LIVE dari halaman Pengaturan (v9.2.5).

        Status ALERT/ring buffer per (perangkat, metrik) DIKLIK: episode yang
        sedang berjalan tidak di-reset, sehingga perubahan nilai threshold
        langsung berlaku pada window berikutnya tanpa kehilangan riwayat
        deteksi. Penukaran referensi dict bersifat atomik terhadap thread
        dispatcher yang sedang mengevaluasi window.
        """
        self.thresholds = thresholds or {"global": {}}
        # Ganti batas berarti episode ALERT lama tidak sah lagi.
        # Riwayat deteksi di disk tetap utuh, tetapi status/konfirmasi aktif
        # dimulai ulang berdasarkan threshold baru.
        self._states.clear()
        self._evaluated.clear()
        self._history.clear()
        self._first_seen.clear()

    def payload_available(self, device):
        return any(x[3] for x in self._history.get(device, ()))

    def evaluated_values(self, device):
        """Nilai deteksi terakhir, untuk log dan penjelasan UI yang konsisten."""
        return self._evaluated.get(device, {}).copy()

    def _rolling_values(self, ts, device, row):
        """Gunakan pembagi/jendela SAMA dengan Output._rolling() di live_analyzer.

        BASE berisi detik nol dan detik aktif. Jika detektor hanya melihat
        detik aktif, pesan normal dengan jeda 10 detik menjadi false positive.
        """
        hist = self._history.setdefault(device, deque())
        if hist and ts != hist[-1][0] + 1:
            hist.clear()
            self._first_seen.pop(device, None)
            for key in list(self._states):
                if key[0] == device:
                    del self._states[key]
        self._first_seen.setdefault(device, ts)
        hist.append((ts, float(row.get("n_publish") or 0),
                     float(row.get("bytes") or 0),
                     float(row.get("payload_count", 0) or 0),
                     float(row.get("payload_max", 0) or 0)))
        while hist and hist[0][0] <= ts - 15:
            hist.popleft()
        span = 15.0  # baseline memakai jendela penuh; pemanasan tidak dievaluasi
        n = sum(x[1] for x in hist)
        b = sum(x[2] for x in hist)
        # Sama dengan grafik: 2 desimal untuk PPS, pembulatan BPS ke byte utuh.
        values = {"pps": round(n / span, 2),
                  "bps": int(b / span),
                  "avg_pkt_size": max((x[4] for x in hist if x[3]), default=0)}
        self._evaluated[device] = values
        return values

    # ------------------------------------------------------------------ utama
    def window_status(self, device, ts):
        """Status instant rolling window; notifikasi episode tetap terpisah."""
        values = self.evaluated_values(device)
        if device not in self._first_seen or ts - self._first_seen[device] < 14:
            return "TIDAK_DIKETAHUI", []
        required = metrics_for(device)
        if not all((self.threshold_for(device, m) or 0) > 0 for m in required):
            return "TIDAK_DIKETAHUI", []
        exceeded = [m for m in required if values.get(m, 0) > self.threshold_for(device, m)]
        if exceeded:
            return "ALERT", exceeded
        # Payload tanpa sampel tidak dinilai; PPS/BPS tetap valid.
        return "OK", []

    def update_window(self, ts, device, mac, row):
        """row = dict n_publish/bytes/avg_pkt_size. Kembalikan list event."""
        self._macs[device] = mac or self._macs.get(device, "-")
        events = []
        # 1) tutup episode lama yang sudah melewati masa recovery (penting bila
        #    perangkat sempat diam lama lalu menyerang lagi -> alert baru tetap muncul)
        for metric in self.params["metrics"]:
            if not metric_enabled(device, metric):
                continue
            st = self._states.get((device, metric))
            if st and st.maybe_recover(ts, self.params["recovery_s"]):
                events.append(self._event(ts, device, metric, "RECOVERY", 0, None, 1.0))
        # 2) Evaluasi nilai 15 dtk yang sama dengan Dashboard dan Grafana.
        # Detik kosong ikut menurunkan rata-rata; tidak membentuk hitungan baru
        # untuk payload saat tidak ada PUBLISH sama sekali.
        values = self._rolling_values(ts, device, row)
        if ts - self._first_seen[device] < 14:
            return events  # pemanasan rolling window
        for metric, value in values.items():
            if not metric_enabled(device, metric):
                continue
            if metric == "avg_pkt_size" and not self.payload_available(device):
                continue
            thr = self.threshold_for(device, metric)
            if thr is None or thr <= 0:
                continue
            st = self._state(device, metric)
            res = st.update(ts, value, thr)
            if res:  # ("ALERT", ratio)
                kind, ratio = res
                cooldown_ok = (st.last_alert_notified is None
                               or (ts - st.last_alert_notified) >= self.params["cooldown_s"])
                if kind == "ALERT" and cooldown_ok:
                    st.last_alert_notified = ts
                ev = self._event(ts, device, metric, kind, value, thr, ratio)
                # v9.2.6: cooldown dulu hanya dihitung tapi tidak dipakai —
                # kini event dalam masa cooldown ditandai notify=False
                # (tetap tercatat, tapi tidak dikirim ke Telegram).
                ev["notify"] = bool(cooldown_ok)
                events.append(ev)
            elif st.status == "ALERT":
                if st.maybe_recover(ts, self.params["recovery_s"]):
                    events.append(self._event(ts, device, metric, "RECOVERY", value, thr,
                                              value / thr if thr else 1.0))
        return events

    def tick(self, ts):
        """Cek RECOVERY semua (perangkat, metrik) — dipanggil tiap detik.

        v9.2.6: sebelumnya recovery hanya dicek ketika perangkat itu sendiri
        mengirim window baru. Node yang berhenti mengirim (mati / diputus
        setelah diserang) tertahan di status ALERT selamanya.
        """
        events = []
        for (device, metric), st in list(self._states.items()):
            if st.maybe_recover(ts, self.params["recovery_s"]):
                events.append(self._event(ts, device, metric, "RECOVERY",
                                          0, None, 1.0))
        return events

    def _event(self, ts, device, metric, kind, value, thr, ratio):
        ev = {
            "ts": int(ts),
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)),
            "device": device,
            "mac": self._macs.get(device, "-"),
            "metric": metric,
            "type": METRIC_TYPE.get(metric, metric.upper()),
            "kind": kind,                       # ALERT | RECOVERY
            "value": round(float(value), 1),
            "threshold": round(float(thr), 1) if thr else None,
            "ratio": round(float(ratio), 2),
            "notify": True,
        }
        if kind == "ALERT":
            ev["hint"] = _hint(metric, ratio)
        self.events.append(ev)
        return ev

    # ------------------------------------------------------------------ status
    def device_status(self, device):
        alerts = [m for (d, m), s in self._states.items()
                  if d == device and s.status == "ALERT"]
        return "ALERT" if alerts else "OK", alerts

    def snapshot(self):
        """Ringkasan status seluruh perangkat untuk state.json."""
        out = {}
        for (device, metric), st in self._states.items():
            d = out.setdefault(device, {"alerts": [], "metrics": {}})
            d["metrics"][metric] = {
                "status": st.status,
                "threshold": self.threshold_for(device, metric),
                "alert_since": st.alert_since,
            }
            if st.status == "ALERT":
                d["alerts"].append(metric)
        return out
