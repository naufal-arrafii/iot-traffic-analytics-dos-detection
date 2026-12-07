# -*- coding: utf-8 -*-
"""Paket QoS Analyzer V17 untuk Dashboard MINT.

init_qos(app) mendaftarkan Blueprint /qos-app. Dirancang AMAN-GAGAL: bila
dependensi (mis. openpyxl) belum terpasang atau ada kesalahan impor, dashboard
MINT tetap berjalan normal dan menu QoS menampilkan petunjuk perbaikan —
tidak pernah menjatuhkan aplikasi utama.
"""
import traceback

STATUS = {"ok": False, "pesan": "belum dimuat", "detail": "", "peringatan": ""}


def bp_excel_ok():
    try:
        from .blueprint import EXCEL_OK
        return bool(EXCEL_OK)
    except Exception:
        return True


def init_qos(app):
    try:
        from .blueprint import bp
        app.register_blueprint(bp)
        STATUS.update(ok=True, pesan="QoS Analyzer V17 aktif", detail="",
                      peringatan="" if bp_excel_ok() else
                      "Modul openpyxl belum terpasang: analisis tetap jalan, tetapi unduhan "
                      "laporan Excel nonaktif. Perbaiki dengan: pip install openpyxl "
                      "(lalu mulai ulang dashboard).")
    except ModuleNotFoundError as e:
        modul = getattr(e, "name", None) or str(e)
        STATUS.update(ok=False,
                      pesan=f"Modul Python '{modul}' belum terpasang.",
                      detail=f"Jalankan: pip install {modul}   "
                             f"(atau pip install -r requirements.txt) lalu mulai ulang dashboard.")
    except Exception as e:                      # jangan jatuhkan dashboard utama
        STATUS.update(ok=False, pesan=f"QoS gagal dimuat: {e.__class__.__name__}: {e}",
                      detail=traceback.format_exc(limit=4))
    return STATUS["ok"]
