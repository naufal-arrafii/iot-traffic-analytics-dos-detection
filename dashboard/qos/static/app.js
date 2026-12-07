/* ============================================================
   MINT QoS Analyzer V15 — app.js
   Developed by Steven Chandra Wijaya
   Interaksi: tema, navigasi sidebar, beranda, animasi upload
   bertahap, toast, dashboard, detail perhitungan, tabel data,
   matriks, referensi (3 PDF lokal), panduan bandwidth,
   fitur V6: Grafik Analisis Trafik (Throughput vs Waktu &
   Jeda antar Paket vs Waktu, bin 2,45 detik) dan tabel Porsi
   Protokol dinamis (dasar rekomendasi bandwidth),
   fitur V7: Contoh Perhitungan Manual bergaya Command
   Prompt, contoh perhitungan throughput di bawah tabel hasil,
   fitur V15: sumber data throughput 2 opsi (MQTT Semua Paket
   MQTT / Tanpa Filter — Semua Paket) + Tabel Perhitungan
   Delay & Jitter per baris (format referensi 1552(2).csv)
   pada Detail Perhitungan.
   ============================================================ */
"use strict";

const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);

/* ---- Integrasi Dashboard MINT: prefix URL, CSRF, mode embed ---- */
const QB = (document.querySelector('meta[name="qos-base"]') || {}).content || "";
const QCSRF = (document.querySelector('meta[name="qos-csrf"]') || {}).content || "";
const EMBED = document.body.classList.contains("embed");

/* ---------------- TEMA (dark/light) ----------------
   V8: ikon matahari/bulan memakai SVG inline (mengganti emoji),
   key localStorage dan logika tema tetap sama persis dengan V7. */
const ICON_SUN = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>';
const ICON_MOON = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>';
const ICON_FILE = '<svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>';
function applyTheme(dark) {
  document.body.classList.toggle("dark", dark);
  $("#themeIcon").innerHTML = dark ? ICON_SUN : ICON_MOON;
  $("#themeText").textContent = dark ? "Mode Terang" : "Mode Gelap";
  localStorage.setItem("mint-theme-v4", dark ? "dark" : "light");
}
$("#themeBtn").addEventListener("click", () => {
  applyTheme(!document.body.classList.contains("dark"));
});
applyTheme(localStorage.getItem("mint-theme-v4") !== "light"); // default: gelap
/* Mode embed (menu QoS di Dashboard MINT): ikuti tema dashboard induk. */
if (EMBED) {
  try {
    const pt = window.parent.document.documentElement.getAttribute("data-theme");
    if (pt) applyTheme(pt !== "light");
  } catch (e) { /* beda origin: abaikan */ }
  window.addEventListener("message", (ev) => {
    if (ev.origin !== window.location.origin) return;
    const d = ev.data || {};
    if (d.type === "mint-theme") applyTheme(d.theme !== "light");
  });
}

/* ---------------- NAVIGASI SIDEBAR ---------------- */
$$(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    $$(".nav-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    $$(".view").forEach((v) => v.classList.remove("active"));
    $("#view-" + btn.dataset.view).classList.add("active");
    window.scrollTo({ top: 0, behavior: "smooth" });
  });
});
function goto(view) {
  const btn = $$(".nav-btn");
  for (const b of btn) { if (b.dataset.view === view) { b.click(); return; } }
}
/* kartu aksi cepat di beranda */
$$("[data-goto]").forEach((el) => {
  el.addEventListener("click", () => goto(el.dataset.goto));
});

/* ---------------- FORMAT ANGKA (id-ID) ---------------- */
function fmt(v, d = 3) {
  if (v === null || v === undefined) return "—";
  return Number(v).toLocaleString("id-ID", { maximumFractionDigits: d });
}

/* ---------- Contoh Perhitungan Throughput di bawah tabel hasil ---------- */
function renderContohTp(d) {
  const card = $("#contohTpCard");
  if (!card) return;
  const blk = d && d.contoh_tp;
  if (!blk || !Array.isArray(blk.lines) || !blk.lines.length) {
    card.hidden = true;
    return;
  }
  $("#contohTpJudul").textContent = blk.judul || "Contoh Perhitungan Throughput";
  const qosVersi = (document.querySelector('meta[name="qos-versi"]') || {}).content || "";
  $("#contohTpTitleBar").textContent =
    (blk.judul || "Contoh Perhitungan Throughput") + (qosVersi ? " — MINT QoS Analyzer " + qosVersi : "");
  $("#contohTpPre").textContent = blk.lines.join("\n");
  card.hidden = false;
}
function fmtFixed(v, d = 4) {
  if (v === null || v === undefined) return "—";
  return Number(v).toLocaleString("id-ID", { minimumFractionDigits: d, maximumFractionDigits: d });
}
function fmtBytes(b) {
  if (b === null || b === undefined) return "—";
  const u = ["B", "KB", "MB", "GB"];
  let i = 0, n = Number(b);
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return fmt(n, i === 0 ? 0 : 1) + " " + u[i];
}
function idn(v, d = 2) {
  if (v === null || v === undefined) return "—";
  return Number(v).toLocaleString("id-ID", { minimumFractionDigits: d, maximumFractionDigits: d });
}
const CAT_CLASS = {
  "Sangat Bagus": "p-great", "Sangat bagus": "p-great",
  "Bagus": "p-good", "Sedang": "p-mid",
  "Buruk": "p-bad", "Jelek": "p-bad",
};
function pillClass(cat) {
  if (!cat) return "p-wait";
  if (CAT_CLASS[cat]) return CAT_CLASS[cat];
  const key = Object.keys(CAT_CLASS).find((k) => cat.startsWith(k));
  if (key) return CAT_CLASS[key];
  if (cat.startsWith("Di luar")) return "p-out";
  return "p-wait";
}
function pill(cat, idx) {
  const cls = pillClass(cat);
  const t = cat || "Belum dapat ditentukan";
  return `<span class="pill ${cls}">${t}${idx ? " · Indeks " + idx : ""}</span>`;
}
function shortReason(reason) {
  if (!reason) return "";
  return String(reason).split(" Tabel 1 jurnal hanya")[0];
}

/* ---------------- HELPER TEKS & TEMA (REVISI V12) ----------------
   esc() dan getCss() dipulihkan pada V12. Pada zip sebelumnya kedua
   helper ini terhapus tanpa sengaja bersama blok JS lama, sehingga
   pemilihan file memunculkan ReferenceError di console: nama file
   tidak tampil di area upload dan hasil analisis tidak pernah
   dirender (gejala "file tidak terbaca"). Seluruh pemakaian esc()
   (~30 titik) dan getCss() pada grafik V6 bergantung pada dua
   fungsi ini — perilaku keduanya identik dengan versi sebelumnya. */
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function getCss(v) {
  return getComputedStyle(document.body).getPropertyValue(v).trim() || "#22d3ee";
}

/* ---------------- TOAST NOTIFIKASI ---------------- */
function toast(msg, type = "info", title = "") {
  const box = $("#toasts");
  const el = document.createElement("div");
  el.className = "toast " + type;
  const icon = type === "ok" ? "✔" : type === "error" ? "✕" : "ℹ";
  el.innerHTML = `<span class="t-ic">${icon}</span>
    <div class="t-body">${title ? `<b>${title}</b><br>` : ""}<span>${msg}</span></div>
    <button class="t-close" aria-label="Tutup">✕</button>`;
  box.appendChild(el);
  const close = () => { el.classList.add("out"); setTimeout(() => el.remove(), 260); };
  el.querySelector(".t-close").addEventListener("click", close);
  setTimeout(close, 7000);
}

/* ---------------- KAPASITAS LINK (V10 FIXED) ----------------
   Fitur penyimpanan bandwidth permanen (menu Konfigurasi Jaringan)
   DIHAPUS. Kapasitas link hanya diisi manual di halaman Analisis QoS
   dan halaman Monitoring QoS Realtime; teks status di bawah input
   bersifat statis (tidak ada lagi fetch /konfigurasi). */

/* ---------------- STATE ---------------- */
let currentId = null;
let currentPage = 0;
const PAGE_SIZE = 50;

/* ---------------- ANIMASI UPLOAD (Analisis QoS) ---------------- */
const fileInput = $("#file"), drop = $("#drop"), form = $("#form");
/* Label format dari ekstensi (indikasi awal di UI); kebenaran format
   tetap divalidasi dari SIGNATURE isi file oleh backend saat analisis. */
const FORMAT_UI = { ".pcap": "PCAP", ".cap": "PCAP", ".pcapng": "PCAPNG", ".csv": "CSV Wireshark" };
fileInput.addEventListener("change", () => {
  const f = fileInput.files[0];
  if (!f) {
    $("#fileHint").innerHTML = "Format dikenali dari isi file, bukan nama file";
    drop.classList.remove("hasfile");
    return;
  }
  const ext = (f.name.match(/\.[^.]+$/) || [""])[0].toLowerCase();
  const fmtLabel = FORMAT_UI[ext]
    ? `Format terdeteksi (ekstensi): ${FORMAT_UI[ext]} — isi file divalidasi saat analisis`
    : `Ekstensi ${esc(ext || "?")} tidak dikenal di daftar, isi file tetap divalidasi saat analisis`;
  $("#fileHint").innerHTML =
    `<span class="file-chip">${ICON_FILE} ${esc(f.name)} · ${fmtBytes(f.size)}</span> — siap dianalisis` +
    `<small class="file-meta">${fmtLabel}</small>`;
  drop.classList.add("hasfile");
  drop.classList.add("gotfile");
  setTimeout(() => drop.classList.remove("gotfile"), 900);
});
["dragenter", "dragover"].forEach((e) => drop.addEventListener(e, (x) => { x.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((e) => drop.addEventListener(e, (x) => { x.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", (e) => {
  if (e.dataTransfer.files.length) {
    fileInput.files = e.dataTransfer.files;
    fileInput.dispatchEvent(new Event("change"));
  }
});

$("#manualLoss").addEventListener("change", (e) => {
  $("#lossInputs").hidden = !e.target.checked;
});

/* V15: pilihan sumber data throughput hanya 2 opsi — tidak ada lagi
   preset kustom (input filter manual dihapus bersama fitur tersebut). */

function setProgress(pct, text) {
  $("#progressWrap").hidden = false;
  $("#progressBar").style.width = pct + "%";
  $("#progressText").textContent = text;
}
function hideProgress() { $("#progressWrap").hidden = true; }
function setStep(id, state) {
  const el = $("#" + id);
  el.classList.remove("active", "done");
  if (state) el.classList.add(state);
}
function resetSteps() {
  ["stepUpload", "stepRead", "stepAnalyze", "stepCalc"].forEach((s) => setStep(s, null));
  $("#upPct").textContent = "";
}

form.addEventListener("submit", (e) => {
  e.preventDefault();
  if (!fileInput.files[0]) {
    showStatus("Pilih file capture terlebih dahulu (.pcap, .pcapng, atau .csv).", true);
    toast("Belum ada file dipilih.", "error", "Upload gagal");
    return;
  }
  /* Validasi input Kapasitas Link / Bandwidth (V5) */
  const bwVal = $("#bwValue").value.trim();
  const bwUnit = $("#bwUnit").value;
  if (bwVal && !(Number(bwVal) > 0)) {
    showStatus("Nilai bandwidth harus berupa angka lebih besar dari 0 (atau kosongkan untuk analisis tanpa persentase).", true);
    toast("Nilai bandwidth tidak valid.", "error", "Kapasitas link");
    return;
  }
  const fd = new FormData(form);
  if (!$("#manualLoss").checked) { fd.delete("loss_sent"); fd.delete("loss_received"); fd.delete("loss_mode"); }
  if (bwVal) {
    fd.set("bandwidth_value", bwVal);
    fd.set("bandwidth_unit", bwUnit);
  } else {
    fd.delete("bandwidth_value"); fd.delete("bandwidth_unit");
  }
  /* V15: sumber data throughput (2 opsi): "mqtt" atau "all" */
  fd.set("mqtt_filter", $("#mqttFilter").value || "mqtt");

  const btn = $("#submitBtn");
  btn.disabled = true;
  $("#status").textContent = "";
  $("#status").className = "status";
  resetSteps();
  setProgress(0, "Mengunggah file… 0%");

  let stageTimer = null;
  const runStages = () => {
    setStep("stepUpload", "done"); setStep("stepRead", "active");
    setProgress(58, "Membaca File…");
    stageTimer = setTimeout(() => {
      setStep("stepRead", "done"); setStep("stepAnalyze", "active");
      setProgress(72, "Menganalisis paket…");
      stageTimer = setTimeout(() => {
        setStep("stepAnalyze", "done"); setStep("stepCalc", "active");
        setProgress(86, "Perhitungan QoS…");
        stageTimer = setTimeout(() => setProgress(94, "Merangkai hasil…"), 1100);
      }, 1200);
    }, 800);
  };

  const xhr = new XMLHttpRequest();
  xhr.open("POST", QB + "/analyze");
  xhr.setRequestHeader("X-CSRF-Token", QCSRF);
  xhr.upload.addEventListener("progress", (ev) => {
    if (ev.lengthComputable) {
      const p = ev.loaded / ev.total;
      setProgress(Math.round(p * 50), `Mengunggah file… ${Math.round(p * 100)}%`);
      $("#upPct").textContent = Math.round(p * 100) + "%";
    }
  });
  xhr.upload.addEventListener("load", () => { setProgress(50, "Mengunggah file… 100%"); runStages(); });
  xhr.addEventListener("load", () => {
    clearTimeout(stageTimer);
    let data;
    try { data = JSON.parse(xhr.responseText); }
    catch {
      showStatus("Respons server tidak dapat dibaca. Coba ulangi.", true);
      toast("Respons server tidak dapat dibaca. Coba ulangi.", "error", "Analisis gagal");
      ["stepUpload", "stepRead", "stepAnalyze", "stepCalc"].forEach((s) => setStep(s, "done"));
      setProgress(100, "Terjadi kesalahan.");
      setTimeout(hideProgress, 1200);
      return finish();
    }
    if (xhr.status !== 200) {
      showStatus(data.error || "Analisis gagal.", true);
      toast(data.error || "Analisis gagal.", "error", "Analisis gagal");
      hideProgress();
      return finish();
    }
    ["stepUpload", "stepRead", "stepAnalyze", "stepCalc"].forEach((s) => setStep(s, "done"));
    setProgress(100, "Selesai! ✓");
    setTimeout(hideProgress, 1100);
    currentId = data.id;
    showResult(data);
    showStatus("✔ Analisis selesai. Lihat Dashboard Hasil, Detail Perhitungan, dan unduh PDF/CSV.", false, "ok");
    toast(`File ${data.filename} berhasil dianalisis (${fmt(data.metrics.packets, 0)} paket).`, "ok", "Analisis selesai");
    setTimeout(() => toast("Grafik Analisis Trafik & Porsi Protokol tampil di menu 02 Analisis QoS.", "info", "Fitur analisis trafik"), 900);
    finish();
    goto("dashboard");
  });
  xhr.addEventListener("error", () => {
    clearTimeout(stageTimer);
    showStatus("Koneksi ke server gagal. Pastikan aplikasi masih berjalan.", true);
    toast("Koneksi ke server gagal. Pastikan aplikasi masih berjalan.", "error", "Upload gagal");
    hideProgress(); finish();
  });
  xhr.send(fd);

  function finish() { btn.disabled = false; }
});

function showStatus(msg, isError, ok) {
  const s = $("#status");
  s.textContent = msg;
  s.className = "status" + (isError ? " error" : ok ? " ok" : "");
}

/* ---------------- ANIMASI DOWNLOAD (nyata) ---------------- */
function fileNameFromDisposition(cd) {
  if (!cd) return null;
  let m = cd.match(/filename\*=UTF-8''([^;]+)/i);
  if (m) { try { return decodeURIComponent(m[1]); } catch { /* lanjut */ } }
  m = cd.match(/filename="?([^\";]+)"?/i);
  return m ? m[1] : null;
}
async function downloadFile(url, el) {
  if (!url || url === "#") { toast("Lakukan analisis terlebih dahulu.", "error", "Unduhan gagal"); return; }
  const label = el.getAttribute("data-label") || "file";
  el.classList.add("busy");
  const oldHtml = el.innerHTML;
  el.innerHTML = `<span class="spin"></span> Menyiapkan…`;
  try {
    const res = await fetch(url);
    if (!res.ok) {
      let msg = "Gagal mengunduh.";
      try { const j = await res.json(); msg = j.error || msg; } catch { /* abaikan */ }
      toast(msg, "error", "Unduhan gagal");
      return;
    }
    const blob = await res.blob();
    const fname = fileNameFromDisposition(res.headers.get("Content-Disposition")) || label;
    const url2 = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url2; a.download = fname;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url2), 5000);
    toast(`${fname} berhasil diunduh.`, "ok", "Unduhan dimulai");
  } catch (err) {
    toast("Koneksi ke server gagal saat mengunduh. Pastikan aplikasi masih berjalan.", "error", "Unduhan gagal");
  } finally {
    el.classList.remove("busy");
    el.innerHTML = oldHtml;
  }
}
$$("a.dl").forEach((a) => {
  a.addEventListener("click", (e) => { e.preventDefault(); downloadFile(a.getAttribute("href"), a); });
});

/* ---------------- RENDER HASIL ANALISIS QoS ---------------- */
function showResult(d) {
  const m = d.metrics;
  const mq = m.mqtt || {};
  window.__lastPreview = (d.preview || []).map((r, i) => ({ ...r, _idx: i }));
  window.__lastMetrics = m;   /* V15: untuk ringkasan kategori tabel Delay & Jitter */
  $("#dashEmpty").hidden = true;
  $("#dashContent").hidden = false;
  $("#detailEmpty").hidden = true;
  $("#dataEmpty").hidden = true;
  $("#dataContent").hidden = false;
  $("#hasilOverlay").hidden = false;
  $("#homeEmpty").hidden = true;
  $("#homeStats").hidden = false;
  showV6Extras(d);   /* V6: ringkasan + grafik trafik + porsi protokol di halaman Analisis QoS */
  loadManualCalc();  /* V7: Contoh Perhitungan Manual (CMD) dari hasil analisis aktif */
  renderContohTp(d); /* Contoh Perhitungan Throughput di bawah tabel hasil */

  const tp = m.throughput, lo = m.loss, de = m.delay, ji = m.jitter;
  const tpMode = tp.mode || "mqtt";
  const sumberLabel = tp.mode_label || (tpMode === "all" ? "Tanpa filter — semua paket" : (mq.filter || "mqtt"));

  const chipsHtml = [
    ["File", d.filename],
    ["Format", (d.format_label || d.format || "").toString()],
    ["Ukuran", d.filesize_human],
    ["Link layer", d.linktype_note || "—"],
    ["Sumber throughput", sumberLabel],
    ["Paket sumber TP", `${fmt(mq.packets ?? 0, 0)} / ${fmt(mq.bytes ?? 0, 0)} byte`],
    ["Kapasitas link digunakan", tp.capacity_bps
      ? `${tp.capacity_human || fmt(tp.capacity_bps, 0) + " bps"} — ${tp.bandwidth_source || ""}`
      : "belum tersedia"],
    ["Waktu analisis", d.analysis_time],
    ["Paket", fmt(m.packets, 0)],
  ].map(([k, v]) => `<span class="chip"><span class="k">${k}:</span> <b>${esc(v ?? "—")}</b></span>`).join("");
  $("#fileChips").innerHTML = chipsHtml;
  $("#homeChips").innerHTML = chipsHtml;

  $("#stPackets").textContent = fmt(m.packets, 0);
  $("#stPacketsSub").textContent = m.packets_no_ts ? `${fmt(m.packets_no_ts, 0)} tanpa timestamp` : `${d.format_label || ""}`;
  $("#stBytes").textContent = fmtBytes(m.bytes);
  $("#stBytesSub").textContent = fmt(m.bytes, 0) + " byte";
  $("#stDuration").textContent = m.duration_s === null ? "—" : fmt(m.duration_s, 6) + " s";
  $("#stDurationSub").textContent = "timestamp terakhir − pertama (seluruh trafik)";
  $("#stThroughput").textContent = tp.bps === null ? "—" : fmt(tp.bps, 0) + " bps";
  $("#stThroughputSub").textContent = tp.kbps === null ? "" :
    `≈ ${fmt(tp.kbps, 2)} Kbps · MQTT (filter ${mq.filter || "mqtt"})`;

  const loCatPill = lo.mode === "manual" ? lo.category
    : (lo.category ? lo.category + " (estimasi capture)" : null);
  const lossSub = lo.mode === "manual"
    ? `Packet loss pengirim–penerima (rumus laporan): ${fmt(lo.sent, 0)} dikirim · ${fmt(lo.received, 0)} diterima · ${fmt(lo.lost, 0)} hilang`
    : `Indikator kehilangan paket dari capture (estimasi): ${fmt(lo.lost_indicators, 0)} lost segment — bukan packet loss end-to-end`;
  const tpSub = tp.pct !== null
    ? `Persamaan 2: <b>${fmt(tp.pct, 3)}%</b> dari kapasitas link ${tp.capacity_human || (fmt(tp.capacity_bps, 0) + " bps")} (${tp.bandwidth_source || ""})`
    : `Throughput dihitung dari ${fmt(mq.packets ?? 0, 0)} paket sumber (${fmt(mq.bytes ?? 0, 0)} byte frame, durasi ${fmt(mq.duration_s ?? 0, 6)} s) — sumber: ${esc(sumberLabel)}. Isi Kapasitas Link pada halaman Analisis QoS bila ingin persentase & kategori dihitung (tidak tersimpan).`;
  const metricCardsTitle = tpMode === "all" ? "Throughput (Semua Paket)" : "Throughput MQTT";
  const cards = `
    ${metricCard(metricCardsTitle, tp.bps === null ? "—" : fmt(tp.bps, 0), "bps" + (tp.kbps !== null ? " · ≈ " + fmt(tp.kbps, 2) + " Kbps" : ""),
      tp.category, tp.index, tpSub)}
    ${metricCard("Packet Loss", lo.pct === null ? "—" : fmt(lo.pct, 4), "%", loCatPill, lo.index, lossSub)}
    ${metricCard("Delay rata-rata", de.avg_ms === null ? "—" : fmt(de.avg_ms, 4), "ms", de.category, de.index,
      `Inter-arrival time dari ${fmt(de.n, 0)} data · min ${fmt(de.min_ms, 4)} / max ${fmt(de.max_ms, 4)} ms`)}
    ${metricCard("Jitter rata-rata", ji.avg_ms === null ? "—" : fmt(ji.avg_ms, 4), "ms", ji.category, ji.index,
      `Nilai mutlak selisih delay dari ${fmt(ji.n, 0)} data · min ${fmt(ji.min_ms, 4)} / max ${fmt(ji.max_ms, 4)} ms`)}`;
  $("#metricCards").innerHTML = cards;
  $("#homeMetric").innerHTML = cards;

  $("#indLost").textContent = fmt(lo.lost_indicators, 0);
  $("#indRetrans").textContent = fmt(lo.retransmissions, 0);
  $("#indDupack").textContent = fmt(lo.duplicate_acks, 0);
  $("#indNote").textContent = lo.mode === "manual"
    ? `Angka-angka ini tetap ditampilkan sebagai informasi pendukung. Packet loss utama dihitung dari data pengirim–penerima yang Anda masukkan, bukan dari indikator di atas.`
    : `Tanpa input pengirim–penerima, angka di atas HANYA indikator dari satu titik capture. Aplikasi tidak menyatakan packet loss end-to-end 0% hanya karena indikator kosong — isi input manual bila jumlah paket dikirim/diterima diketahui.`;

  const rekap = [
    ["Throughput (MQTT)", tp.bps === null ? "—" : fmt(tp.bps, 3) + " bps" + (tp.pct !== null ? ` (${fmt(tp.pct, 3)}%)` : " (aktual)"), tp],
    ["Packet Loss", lo.pct === null ? "—" : fmt(lo.pct, 4) + " %", { ...lo, category: loCatPill }],
    ["Delay rata-rata", de.avg_ms === null ? "—" : fmt(de.avg_ms, 4) + " ms", de],
    ["Jitter rata-rata", ji.avg_ms === null ? "—" : fmt(ji.avg_ms, 4) + " ms", ji],
  ];
  $("#rekapBody").innerHTML = rekap.map(([name, val, x]) => `
    <tr>
      <td><b>${name}</b></td>
      <td class="num">${val}</td>
      <td style="text-align:center">${x.index ?? "—"}</td>
      <td style="text-align:center">${pill(x.category, null)}</td>
      <td>${esc(shortReason(x.reason || ""))}</td>
    </tr>`).join("");

  if (m.overall_index !== null) {
    $("#rekapBody").innerHTML += `
      <tr><td><b>Indeks gabungan</b> <span class="muted">(info tambahan)</span></td>
      <td class="num">${fmt(m.overall_index, 2)}</td>
      <td style="text-align:center">${fmt(m.overall_index, 2)}</td>
      <td style="text-align:center"><span class="pill p-wait">Rata-rata 4 parameter</span></td>
      <td>Rata-rata indeks throughput, packet loss, delay, dan jitter. Bukan bagian matriks laporan.</td></tr>`;
  }

  $("#tpSourceNote").innerHTML =
    `<span class="src-tag">🔗 Sumber:</span> ${esc(tp.reference || m.referensi_throughput || "")} ` +
    `${esc(tp.reference_pages || m.referensi_halaman || "")} ` +
    `<a href="${QB}/referensi?buka=saskara" data-ref-link class="src-link">Baca jurnal (PDF) →</a>`;

  $("#conclusionBox").innerHTML = m.conclusion.map((s) => `<p>${esc(s)}</p>`).join("");

  const warns = [...(d.parser_warnings || []), ...m.warnings.filter((w) => !d.parser_warnings.includes(w))];
  $("#warnBox").hidden = warns.length === 0;
  $("#warnList").innerHTML = warns.map((w) => `<li>${esc(w)}</li>`).join("");

  $("#btnExcel").href = `${QB}/export/${currentId}/xlsx`;
  $("#btnCsvData").href = `${QB}/export/${currentId}/csv`;
  $("#btnCsvData2").href = `${QB}/export/${currentId}/csv`;
  $("#btnLaporanPdf").setAttribute("href", `${QB}/laporan/pdf/${currentId}`);

  renderDetail(m);
  renderMatrix(m);
  renderOverlay(m);
  currentPage = 0;
  loadPage();
  djPage = 0;
  loadDjTable();   /* V15: Tabel Perhitungan Delay & Jitter (format 1552(2).csv) */
}

function metricCard(title, value, unit, cat, idx, sub) {
  return `<article class="metric">
    <div class="metric-top"><h3>${title}</h3>${pill(cat, idx)}</div>
    <div class="value">${value}</div>
    <div class="unit">${unit}</div>
    <p class="sub">${sub}</p>
  </article>`;
}

/* ---------------- DETAIL PERHITUNGAN ---------------- */
function renderDetail(m) {
  const tp = m.throughput, lo = m.loss, de = m.delay, ji = m.jitter;

  const section = (id, title, cat, idx, body) => `
    <div class="card param" id="${id}">
      <div class="param-head"><h3>${title}</h3>${pill(cat, idx)}</div>${body}</div>`;

  const stepsHtml = (steps) => `<ol class="steps-list">${steps.map((s) => `
      <li><span class="sl-label">${esc(s.label)}</span>
          <span class="sl-expr">${esc(s.expr)}</span>
          <span class="sl-res">${esc(s.result)}</span></li>`).join("")}</ol>`;

  const varsHtml = (vars) => `<div class="var-list">${vars.map((v) => `
      <div class="var-item"><b>${esc(v.name)}</b><span>${esc(v.desc)}</span></div>`).join("")}</div>`;

  const prevRows = window.__lastPreview || [];
  const samples = [];
  /* V15: contoh memakai konvensi file referensi — delay baris N = paket N → N+1 */
  for (let i = 0; i + 1 < prevRows.length && samples.length < 5; i++) {
    if (prevRows[i].delay_ms !== null && prevRows[i + 1]) {
      samples.push({ cur: prevRows[i], next: prevRows[i + 1] });
    }
  }
  const sampleTable = samples.length ? `
    <div class="table-wrap" style="margin:10px 0">
      <table><thead><tr><th>No. Paket</th><th>time 2 (s)</th><th>time 1 (s)</th><th>Selisih (s)</th><th>Delay (ms)</th></tr></thead>
      <tbody>${samples.map((s) => `
        <tr><td class="num">${s.cur.no} → ${s.next.no}</td>
        <td class="num">${fmt(s.next.time_s, 7)}</td>
        <td class="num">${fmt(s.cur.time_s, 7)}</td>
        <td class="num">${fmt(s.next.time_s - s.cur.time_s, 7)}</td>
        <td class="num">${fmt(s.cur.delay_ms, 4)}</td></tr>`).join("")}</tbody></table>
    </div>` : "";

  const refLink = `<a href="${QB}/referensi?buka=saskara" data-ref-link class="src-link">Baca jurnal (PDF) →</a>`;
  const mq = m.mqtt || {};
  const tpMode = tp.mode || "mqtt";
  const sumberLabel = tp.mode_label || (tpMode === "all" ? "Tanpa filter — semua paket" : (mq.filter || "mqtt"));
  const namaData = tpMode === "all" ? "Semua Paket" : "Paket MQTT";
  const tpBody = `
    <div class="formula-code">Throughput (bps) = (Total Byte ${namaData} × 8) / Durasi Pengamatan (detik)
Sumber data throughput: ${esc(sumberLabel)} — ukuran FRAME, konsisten statistik Wireshark
Persamaan 2 (jurnal): Persentase Throughput = (Throughput / Alokasi Bandwidth User) × 100%</div>
    ${varsHtml(tp.variables)}
    <b class="muted" style="font-size:12px">Data yang digunakan:</b>
    <div class="var-list">
      <div class="var-item"><b>Sumber Data Throughput</b><span>${esc(sumberLabel)} — ${tpMode === "all" ? "seluruh paket dalam file, tanpa membatasi protokol" : "seluruh paket MQTT yang terdeteksi (bukan hanya PUBLISH)"}; dipakai konsisten di Dashboard, Detail, Grafik nilai utama, Tabel, PDF, dan CSV</span></div>
      <div class="var-item"><b>Jumlah Paket</b><span>${fmt(mq.packets ?? 0, 0)} paket (${fmt(mq.messages ?? 0, 0)} pesan MQTT)</span></div>
      <div class="var-item"><b>Total Byte ${namaData}</b><span>${fmt(mq.bytes ?? 0, 0)} byte — ukuran frame (bukan payload saja)</span></div>
      <div class="var-item"><b>Durasi Pengamatan</b><span>${mq.duration_s === null || mq.duration_s === undefined ? "—" : fmt(mq.duration_s, 6)} detik — selisih timestamp paket pertama dan terakhir pada sumber data</span></div>
      <div class="var-item"><b>Kapasitas Link (Alokasi Bandwidth User)</b><span>${tp.capacity_bps ? (tp.capacity_human || fmt(tp.capacity_bps, 0) + " bps") + " — " + (tp.bandwidth_source || "") : "belum diisi — masukkan kapasitas link pada Analisis QoS (input manual, tidak tersimpan)"}</span></div>
    </div>
    ${stepsHtml(tp.steps)}
    <div class="result-line"><span class="big">${tp.bps === null ? "—" : fmt(tp.bps, 0)}</span>
      <span>bps${tp.kbps !== null ? " ≈ " + fmt(tp.kbps, 3) + " Kbps ≈ " + fmt(tp.mbps, 6) + " Mbps" : ""}</span></div>
    ${tp.pct !== null ? `<div class="result-line"><span class="big">${fmt(tp.pct, 3)}%</span>
      <span>— Persamaan 2: ( ${fmt(tp.bps, 0)} bps / ${fmt(tp.capacity_bps, 0)} bps = ${tp.capacity_human || "kapasitas link"} ) × 100%</span></div>` : ""}
    <div class="reason">${esc(tp.reason || "")}</div>
    <div class="src-line">🔗 <b>Sumber kategori:</b> ${esc(tp.reference || "")} ${esc(tp.reference_pages || "")} ${refLink}</div>
    <div class="note-line">${esc(tp.note)}</div>
    <div class="note-line"><b>Catatan:</b> ${esc(mq.semua_trafik_note || "Pilihan sumber throughput HANYA memengaruhi Throughput; Packet Loss, Delay, Jitter, grafik trafik, dan porsi protokol tetap dihitung atas SELURUH trafik dalam file.")}</div>`;

  const lossModeLabel = lo.mode === "manual"
    ? "Packet loss PENGIRIM–PENERIMA (sesuai rumus laporan — dari data jumlah paket dikirim vs diterima)"
    : "INDIKATOR KEHILANGAN PAKET DARI CAPTURE (estimasi satu titik — BUKAN packet loss end-to-end)";
  const loCat = lo.mode === "manual" ? lo.category
    : (lo.category ? lo.category + " (estimasi capture)" : null);
  const loBody = `
    <div class="formula-code">Packet Loss (%) = ((Jumlah Paket Dikirim − Jumlah Paket Diterima) / Jumlah Paket Dikirim) × 100%</div>
    <div class="mode-line">${lossModeLabel}</div>
    ${varsHtml(lo.variables)}
    ${stepsHtml(lo.steps)}
    <div class="result-line"><span class="big">${lo.pct === null ? "—" : fmt(lo.pct, 4)}</span>
      <span>% — ${lo.mode === "manual" ? "dari data pengirim vs penerima" : "perkiraan dari indikator capture (bukan end-to-end)"}</span></div>
    <div class="reason">${esc(lo.reason || "")}</div>
    <div class="note-line"><b>Catatan keterbatasan:</b> ${esc(lo.note)}
      ${lo.retransmissions ? ` Retransmission terdeteksi: ${fmt(lo.retransmissions, 0)} · Duplicate ACK: ${fmt(lo.duplicate_acks, 0)} (dilaporkan terpisah, bukan jumlah paket hilang).` : ""}</div>`;

  const deBody = `
    <div class="formula-code">Delay (ms) = (Time 2 − Time 1) × 1000
Time 2 = timestamp paket berikutnya · Time 1 = timestamp paket sebelumnya
Average Delay = Total Delay / Jumlah sampel Delay valid</div>
    ${varsHtml(de.variables)}
    ${stepsHtml(de.steps)}
    ${samples.length ? sampleTable : ""}
    <div class="result-line"><span class="big">${de.avg_ms === null ? "—" : fmt(de.avg_ms, 4)}</span>
      <span>ms — dari ${fmt(de.n, 0)} sampel Delay valid (baris pertama memiliki delay: paket #1 → #2; baris terakhir kosong: tidak ada paket berikutnya)</span></div>
    <div class="reason">${esc(de.reason || "")}</div>
    <div class="note-line">${esc(de.note)}
      <div class="src-line">🔗 <b>Sumber kategori:</b> Matriks TIPHON — Tabel 2 jurnal
      Saskara et al. (2024), hlm. 54. <a href="${QB}/referensi?buka=saskara" data-ref-link="saskara" class="src-link">Baca jurnal (PDF) →</a></div></div>`;

  const jiBody = `
    <div class="formula-code">Jitter (ms) = ABS(Delay 2 − Delay 1)
Delay 2 = nilai Delay berikutnya (baris ini) · Delay 1 = nilai Delay baris sebelumnya
Average Jitter = Total Jitter / Jumlah sampel Jitter valid</div>
    ${varsHtml(ji.variables)}
    ${stepsHtml(ji.steps)}
    <div class="result-line"><span class="big">${ji.avg_ms === null ? "—" : fmt(ji.avg_ms, 4)}</span>
      <span>ms — dari ${fmt(ji.n, 0)} sampel Jitter valid (baris pertama tidak memiliki Delay sebelumnya sehingga jitter-nya kosong)</span></div>
    <div class="reason">${esc(ji.reason || "")}</div>
    <div class="note-line">${esc(ji.note)}
      <div class="src-line">🔗 <b>Sumber kategori:</b> Matriks TIPHON — Tabel 3 jurnal
      Saskara et al. (2024), hlm. 54. <a href="${QB}/referensi?buka=saskara" data-ref-link="saskara" class="src-link">Baca jurnal (PDF) →</a></div></div>`;

  const djLink = `<div class="note-line"><b>Tabel per baris:</b> rincian perhitungan setiap baris (No, Time, time 2, time 1, delay, delay 1, delay 2, jitter) tampil pada <b>Tabel Perhitungan Delay &amp; Jitter</b> di bawah kartu ini, dan ikut tersimpan di dalam <b>Download CSV Hasil QoS</b> beserta rumusnya.</div>`;

  $("#detailContent").innerHTML =
    section("detail-throughput", "1 · Throughput", tp.category, tp.index, tpBody) +
    section("detail-loss", "2 · Packet Loss", loCat, lo.index, loBody +
      `<div class="src-line">🔗 <b>Sumber kategori:</b> Matriks TIPHON — Tabel 4 jurnal
       Saskara et al. (2024), hlm. 55. <a href="${QB}/referensi?buka=saskara" data-ref-link="saskara" class="src-link">Baca jurnal (PDF) →</a></div>`) +
    section("detail-delay", "3 · Delay / Latency", de.category, de.index, deBody + djLink) +
    section("detail-jitter", "4 · Jitter", ji.category, ji.index, jiBody);
  $("#djCard").hidden = false;
}

/* ---------------- V15: TABEL PERHITUNGAN DELAY & JITTER ---------------- */
/* Format file referensi 1552(2).csv — kolom: No, Time, (kosong), (kosong),
   time 2, time 1, delay, (kosong), delay 1, delay 2, jitter. Data diambil
   dari endpoint /delayjitter/<rid> (satu sumber perhitungan dengan
   Dashboard/PDF/CSV), paginasi 100 baris + ringkasan di bawah tabel. */
const DJ_PAGE_SIZE = 100;
let djPage = 0;

function fmtIdNum(v, d = 4) {
  if (v === null || v === undefined) return "";
  return Number(v).toLocaleString("id-ID", { minimumFractionDigits: d, maximumFractionDigits: d });
}

async function loadDjTable() {
  if (!currentId) return;
  const body = $("#djBody");
  try {
    const res = await fetch(`${QB}/delayjitter/${currentId}?offset=${djPage * DJ_PAGE_SIZE}&limit=${DJ_PAGE_SIZE}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Gagal memuat tabel Delay & Jitter");
    const rows = data.rows || [];
    body.innerHTML = rows.length ? rows.map((r) => `
      <tr>
        <td class="num">${r.no}</td>
        <td class="num">${r.time_s === null || r.time_s === undefined ? "" : fmt(r.time_s, 7)}</td>
        <td class="dj-sep"></td><td class="dj-sep"></td>
        <td class="num">${r.time2 === null || r.time2 === undefined ? "" : fmt(r.time2, 7)}</td>
        <td class="num">${r.time1 === null || r.time1 === undefined ? "" : fmt(r.time1, 7)}</td>
        <td class="num">${r.delay_ms === null || r.delay_ms === undefined ? "-" : fmtIdNum(r.delay_ms, 4)}</td>
        <td class="dj-sep"></td>
        <td class="num">${r.delay1 === null || r.delay1 === undefined ? "" : fmtIdNum(r.delay1, 4)}</td>
        <td class="num">${r.delay2 === null || r.delay2 === undefined ? "" : fmtIdNum(r.delay2, 4)}</td>
        <td class="num">${r.jitter_ms === null || r.jitter_ms === undefined ? "-" : fmtIdNum(r.jitter_ms, 4)}</td>
      </tr>`).join("")
      : `<tr><td colspan="11" style="text-align:center;color:var(--muted)">Tidak ada baris pada halaman ini.</td></tr>`;
    const start = data.offset + 1, end = data.offset + rows.length;
    $("#djPageInfo").textContent = `Menampilkan ${start}–${end} dari ${fmt(data.total, 0)} baris (paginasi ${DJ_PAGE_SIZE} baris/halaman)`;
    $("#djPrev").disabled = djPage === 0;
    $("#djNext").disabled = end >= data.total;

    /* Ringkasan di bawah tabel — nilai berasal dari tabel per baris yang sama */
    const s = data.summary || {};
    const m = (window.__lastMetrics) || {};
    const de = m.delay || {}, ji = m.jitter || {};
    $("#djSumBody").innerHTML = `
      <tr><td><b>Delay</b></td><td class="num">${fmt(s.delay_n ?? 0, 0)}</td>
      <td class="num">${s.delay_sum_ms === null || s.delay_sum_ms === undefined ? "-" : fmtIdNum(s.delay_sum_ms, 4)}</td>
      <td class="num">${s.delay_avg_ms === null || s.delay_avg_ms === undefined ? "-" : fmtIdNum(s.delay_avg_ms, 4)}</td>
      <td style="text-align:center">${de.category ? pill(de.category, de.index) : "—"}</td></tr>
      <tr><td><b>Jitter</b></td><td class="num">${fmt(s.jitter_n ?? 0, 0)}</td>
      <td class="num">${s.jitter_sum_ms === null || s.jitter_sum_ms === undefined ? "-" : fmtIdNum(s.jitter_sum_ms, 4)}</td>
      <td class="num">${s.jitter_avg_ms === null || s.jitter_avg_ms === undefined ? "-" : fmtIdNum(s.jitter_avg_ms, 4)}</td>
      <td style="text-align:center">${ji.category ? pill(ji.category, ji.index) : "—"}</td></tr>`;
  } catch (err) {
    body.innerHTML = `<tr><td colspan="11">${esc(err.message)}</td></tr>`;
  }
}

$("#djPrev").addEventListener("click", () => { if (djPage > 0) { djPage--; loadDjTable(); } });
$("#djNext").addEventListener("click", () => { djPage++; loadDjTable(); });

/* ---------------- MATRIKS & KLASIFIKASI ---------------- */
function renderMatrix(m) {
  const T1 = (m && m.tabel1_throughput) || [
    { kategori: "Sangat bagus", indeks: 4, nilai: "100%" },
    { kategori: "Bagus", indeks: 3, nilai: "75%" },
    { kategori: "Sedang", indeks: 2, nilai: "50%" },
    { kategori: "Jelek", indeks: 1, nilai: "<25%" },
  ];
  $("#tabel1Body").innerHTML = T1.map((r) => `
    <tr><td class="cat-cell">${pill(r.kategori, r.indeks)}</td>
    <td>${esc(r.nilai)}</td><td>${r.indeks}</td></tr>`).join("");
  $("#tabel1Note").textContent =
    "Keterangan: tabel di atas adalah nilai acuan apa adanya dari Tabel 1 jurnal (hlm. 53); rentang antar nilai " +
    "tidak dijelaskan secara eksplisit. Aturan V5: p<25% → Jelek (kondisi eksplisit tabel); 25–50% → Belum memiliki " +
    "dasar klasifikasi yang jelas (rentang tidak dijelaskan jurnal dan tanpa contoh penerapan — kategori tidak dikarang); " +
    "50–75% → Bagus dan >75% → Sangat bagus (dasar rentang: penerapan tabel oleh penulis jurnal — Tabel 5 hlm. 57 & " +
    "Tabel 9 hlm. 59: 73,93% → indeks 3; 84,30% → indeks 4). Tidak ada batas baru yang dikarang tanpa dasar ilmiah.";

  const M = [
    ["Sangat Bagus", 4, "0", "<150", "0"],
    ["Bagus", 3, "3", "150–300", "0–75"],
    ["Sedang", 2, "15", "300–450", "75–125"],
    ["Buruk", 1, ">25", ">450", ">125"],
  ];
  $("#matrixBody").innerHTML = M.map((r) => `
    <tr><td class="cat-cell">${pill(r[0], r[1])}</td><td>${r[1]}</td>
    <td>${r[2]}</td><td>${r[3]}</td><td>${r[4]}</td></tr>`).join("");
}

function renderOverlay(m) {
  const tp = m.throughput, lo = m.loss, de = m.delay, ji = m.jitter;
  const loPill = lo.mode === "manual" ? lo.category
    : (lo.category ? lo.category + " (estimasi capture)" : null);
  const overlayLoss = { ...lo, category: loPill };
  const rows = [
    ["Throughput (%) — Tabel 1 jurnal", tp.pct === null ? (tp.bps === null ? "—" : fmt(tp.bps, 3) + " bps (aktual)") : fmt(tp.pct, 3) + " %", tp],
    ["Packet Loss (%)", lo.pct === null ? "—" : fmt(lo.pct, 4) + " %", overlayLoss],
    ["Delay (ms)", de.avg_ms === null ? "—" : fmt(de.avg_ms, 4) + " ms", de],
    ["Jitter (ms)", ji.avg_ms === null ? "—" : fmt(ji.avg_ms, 4) + " ms", ji],
  ];
  $("#overlayBody").innerHTML = rows.map(([name, val, x]) => `
    <tr><td><b>${name}</b></td><td class="num">${val}</td>
    <td style="text-align:center">${x.index ?? "—"}</td>
    <td style="text-align:center">${pill(x.category, null)}</td>
    <td>${esc(x.reason || "")}</td></tr>`).join("");
}

/* ---------------- TABEL DATA PAKET ---------------- */
async function loadPage() {
  if (!currentId) return;
  try {
    const res = await fetch(`${QB}/data/${currentId}?offset=${currentPage * PAGE_SIZE}&limit=${PAGE_SIZE}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Gagal memuat data");
    window.__lastPreview = data.rows.map((r, i) => ({ ...r, _idx: currentPage * PAGE_SIZE + i }));
    renderDataTable(data);
  } catch (err) {
    $("#dataBody").innerHTML = `<tr><td colspan="10">${esc(err.message)}</td></tr>`;
  }
}

function renderDataTable(data) {
  const q = ($("#searchBox").value || "").toLowerCase();
  const rows = window.__lastPreview.filter((r) =>
    !q || [r.no, r.time_s, r.src, r.dst, r.protocol, r.length, r.mqtt, r.info]
      .some((x) => String(x ?? "").toLowerCase().includes(q)));
  $("#dataBody").innerHTML = rows.length ? rows.map((r) => `
    <tr>
      <td class="num">${r.no}</td>
      <td class="num">${r.time_s === null ? "—" : fmt(r.time_s, 7)}</td>
      <td>${esc(r.src)}</td><td>${esc(r.dst)}</td><td>${esc(r.protocol)}</td>
      <td class="num">${fmt(r.length, 0)}</td>
      <td style="text-align:center">${r.mqtt ? `<span class="pill p-good">${esc(r.mqtt)}</span>` : ""}</td>
      <td class="num">${r.delay_ms === null ? "—" : fmt(r.delay_ms, 4)}</td>
      <td class="num">${r.jitter_ms === null ? "—" : fmt(r.jitter_ms, 4)}</td>
      <td style="max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(r.info)}</td>
    </tr>`).join("")
    : `<tr><td colspan="10" style="text-align:center;color:var(--muted)">Tidak ada baris yang cocok di halaman ini.</td></tr>`;

  const start = data.offset + 1, end = data.offset + data.rows.length;
  $("#pageInfo").textContent = `Menampilkan ${start}–${end} dari ${fmt(data.total, 0)} paket`;
  $("#prevPage").disabled = currentPage === 0;
  $("#nextPage").disabled = end >= data.total;
}

$("#prevPage").addEventListener("click", () => { if (currentPage > 0) { currentPage--; loadPage(); } });
$("#nextPage").addEventListener("click", () => { currentPage++; loadPage(); });
$("#searchBox").addEventListener("input", () => {
  if (window.__lastPreview) renderDataTable({ offset: currentPage * PAGE_SIZE, rows: window.__lastPreview, total: window.__lastPreview.length });
});

/* ---------------- REFERENSI & PDF VIEWER (2 dokumen lokal — V17) ---------------- */
const REF_INFO = {
  saskara: {
    title: "Saskara et al. (2024) — Evaluasi Kualitas Jaringan Undiksha Harmoni (JATI Vol. 14 No. 1)",
    pdf: QB + "/referensi/pdf/saskara",
    unduh: QB + "/referensi/unduh/saskara",
  },
  /* V17: entri "akbar" DIHAPUS dari PDF viewer — halaman referensi menampilkan
     DUA jurnal (Saskara, Ridwan). Matriks TIPHON tetap dipakai seperti
     sebelumnya; penjelasan sumbernya tidak diubah. Tautan ?buka=akbar lama
     otomatis jatuh ke saskara pada openRef(). */
  ridwan: {
    title: "Ridwan, Solehudin & Rozikin (2024) — Analisis QoS Jaringan Wireless dengan Penerapan PCQ (JATI Vol. 8 No. 3)",
    pdf: QB + "/referensi/pdf/ridwan",
    unduh: QB + "/referensi/unduh/ridwan",
  },
};
function openRef(id) {
  goto("referensi");
  const info = REF_INFO[id] || REF_INFO.saskara;
  const wrap = $("#pdfViewerWrap"), frame = $("#pdfFrame");
  $("#pdfTitle").textContent = info.title;
  $("#pdfTab").href = info.pdf;
  $("#pdfUnduh").href = info.unduh;
  wrap.hidden = false;
  if (frame.getAttribute("src") !== info.pdf) {
    frame.src = info.pdf + "#view=FitH";
  }
  setTimeout(() => wrap.scrollIntoView({ behavior: "smooth", block: "start" }), 120);
}
$$("[data-open-ref]").forEach((b) => b.addEventListener("click", () => openRef(b.dataset.openRef)));
$("#pdfClose").addEventListener("click", () => {
  $("#pdfViewerWrap").hidden = true;
  $("#pdfFrame").src = "";
});
document.addEventListener("click", (e) => {
  const link = e.target.closest("[data-ref-link]");
  if (!link) return;
  e.preventDefault();
  openRef(link.getAttribute("data-ref-link") || "saskara");
});
window.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(location.search);
  if (params.get("buka")) openRef(params.get("buka"));
});

/* ============================================================
   V10 FIXED: blok "Konfigurasi Jaringan — simpan/hapus" DIHAPUS
   bersama fitur penyimpanan bandwidth permanen.
   ============================================================ */

/* ============================================================
   V6 — GRAFIK ANALISIS TRAFIK & PORSI PROTOKOL
   Dua grafik garis (canvas murni, tanpa library — tetap offline)
   dengan bin 2,45 detik + tabel protokol dinamis yang dapat
   diurutkan. Data berasal dari metrics.grafik & metrics.porsi_
   protokol hasil qos_engine.analyze() pada /analyze.
   ============================================================ */

function fmtBpsIdn(bps) {
  if (bps === null || bps === undefined) return "—";
  if (bps >= 1e9) return idn(bps / 1e9, 2) + " Gbps";
  if (bps >= 1e6) return idn(bps / 1e6, 2) + " Mbps";
  if (bps >= 1e3) return idn(bps / 1e3, 2) + " Kbps";
  return idn(bps, 0) + " bps";
}
function fmtTickS(v) {
  const d = v >= 100 ? 0 : (v >= 10 ? 1 : 2);
  return Number(v).toLocaleString("id-ID", { maximumFractionDigits: d }) + " s";
}
function niceMax(v) {
  if (!isFinite(v) || v <= 0) return 1;
  const exp = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) {
    if (m * exp >= v) return m * exp;
  }
  return 10 * exp;
}

/* ---------- Render bagian V6 setelah analisis berhasil ---------- */
function showV6Extras(d) {
  const m = d.metrics;
  $("#v6hasil").hidden = false;

  /* 1. Ringkasan hasil QoS (nilai sama dengan Dashboard 04) */
  const tp6 = m.throughput || {};
  const mq6 = m.mqtt || {};
  const chips = [
    ["File", d.filename],
    ["Format", (d.format_label || d.format || "").toString()],
    ["Ukuran", d.filesize_human],
    ["Sumber throughput", (tp6.mode_label || (tp6.mode === "all" ? "Tanpa filter — semua paket" : (mq6.filter || "mqtt")))],
    ["Paket sumber TP", `${fmt(mq6.packets ?? 0, 0)} / ${fmt(mq6.bytes ?? 0, 0)} byte`],
    ["Kapasitas link digunakan", tp6.capacity_bps
      ? `${tp6.capacity_human || fmt(tp6.capacity_bps, 0) + " bps"} — ${tp6.bandwidth_source || ""}`
      : "belum tersedia"],
    ["Waktu analisis", d.analysis_time],
    ["Paket", fmt(m.packets, 0)],
  ].map(([k, v]) => `<span class="chip"><span class="k">${k}:</span> <b>${esc(v ?? "—")}</b></span>`).join("");
  $("#v6chips").innerHTML = chips;
  const pill = $("#v6pillFmt");
  pill.hidden = false;
  pill.textContent = d.format_label || d.format || "";

  $("#v6stPackets").textContent = fmt(m.packets, 0);
  $("#v6stPacketsSub").textContent = m.packets_no_ts
    ? `${fmt(m.packets_no_ts, 0)} tanpa timestamp` : (d.format_label || "");
  $("#v6stBytes").textContent = fmtBytes(m.bytes);
  $("#v6stBytesSub").textContent = fmt(m.bytes, 0) + " byte";
  $("#v6stDuration").textContent = m.duration_s === null ? "—" : fmt(m.duration_s, 6) + " s";
  $("#v6stDurationSub").textContent = "timestamp terakhir − pertama";
  $("#v6stThroughput").textContent = (tp6.kbps === null || tp6.kbps === undefined)
    ? "—" : fmt(tp6.kbps, 3) + " Kbps";
  $("#v6stThroughputSub").textContent = tp6.category
    ? `${tp6.category} (indeks ${tp6.index}) — ` +
      (tp6.pct === null || tp6.pct === undefined
        ? "persentase butuh kapasitas link"
        : idn(tp6.pct, 3) + "% dari kapasitas link")
    : "";
  /* 2. Grafik Analisis Trafik */
  window.__v6last = m.grafik || { tersedia: false };
  renderV6Grafik(window.__v6last);

  /* 3. Porsi Protokol */
  const p = m.porsi_protokol || {};
  window.__porsiState = {
    baris: p.baris || [],
    key: "byte", dir: -1,
    tersedia: !!p.tersedia,
    alasan: p.alasan || "Tidak ada data protokol.",
  };
  renderPorsiTable();
  $("#v6porsiNotes").innerHTML = (p.tersedia ? (p.catatan || []) : [window.__porsiState.alasan])
    .map((t) => `<li>${esc(t)}</li>`).join("");
}

function renderV6Grafik(g) {
  const notes = $("#v6grafikNotes");
  if (!g || !g.tersedia) {
    const msg = (g && g.alasan) || "Grafik tidak dapat dihitung dari data ini.";
    drawLineChart("chartTpTime", null, null, { emptyMsg: msg });
    drawLineChart("chartIatTime", null, null, { emptyMsg: msg });
    notes.innerHTML = `<li>${esc(msg)}</li>`;
    return;
  }
  const tps = g.throughput, iat = g.iat;
  drawLineChart("chartTpTime", tps.waktu_s, tps.kbps, {
    xEnd: g.durasi_s,
    avgY: g.avg_kbps,
    unit: "Kbps",
    fmtY: (v) => idn(v, v >= 100 ? 0 : v >= 10 ? 1 : 2),
    tip: (i) => [
      `<b>t = ${fmtTickS(tps.waktu_s[i])}</b>`,
      `${idn(tps.kbps[i], 2)} Kbps`,
      `${fmt(tps.n_paket[i], 0)} paket · ${fmt(tps.byte[i], 0)} byte`,
    ],
  });
  drawLineChart("chartIatTime", iat.waktu_s, iat.ms, {
    xEnd: g.durasi_s,
    unit: "ms",
    nulls: true,
    fmtY: (v) => idn(v, v >= 100 ? 0 : v >= 10 ? 1 : 2),
    tip: (i) => [
      `<b>t = ${fmtTickS(iat.waktu_s[i])}</b>`,
      iat.ms[i] === null || iat.ms[i] === undefined
        ? "tidak ada jeda di interval ini" : `${idn(iat.ms[i], 3)} ms rata-rata`,
      iat.ms[i] === null || iat.ms[i] === undefined
        ? "interval tanpa jeda yang dapat dirata-rata" : `${fmt(iat.n_jeda[i], 0)} jeda antar paket`,
    ],
  });
  notes.innerHTML = (g.catatan || []).map((t) => `<li>${esc(t)}</li>`).join("");
}

/* ---------- Grafik garis canvas (sumbu, grid, tooltip) ---------- */
function drawLineChart(canvasId, xs, ys, opts) {
  opts = opts || {};
  const cv = document.getElementById(canvasId);
  if (!cv) return;
  const dark = document.body.classList.contains("dark");
  const dpr = window.devicePixelRatio || 1;
  const w = Math.max(320, cv.clientWidth || (cv.parentElement && cv.parentElement.clientWidth) || 900);
  const h = 250;
  cv.width = Math.round(w * dpr);
  cv.height = Math.round(h * dpr);
  cv.style.height = h + "px";
  const ctx = cv.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);

  if (!xs || !ys || xs.length === 0 || ys.length !== xs.length) {
    ctx.fillStyle = dark ? "#8b96a3" : "#5f6b78";
    ctx.font = "12.5px Inter, Segoe UI, Arial";
    ctx.textAlign = "center"; ctx.textBaseline = "middle";
    ctx.fillText(opts.emptyMsg || "Grafik tidak dapat dihitung dari data ini.", w / 2, h / 2);
    cv.__v6meta = null;
    return;
  }

  const padL = 62, padR = 14, padT = 14, padB = 28;
  const plotW = w - padL - padR, plotH = h - padT - padB;
  const yv = ys.filter((v) => v !== null && v !== undefined);
  const yMax = niceMax(Math.max(0, ...(yv.length ? yv : [0])) * 1.08);
  const xEnd = (opts.xEnd && opts.xEnd > 0) ? opts.xEnd
    : Math.max(xs[xs.length - 1], 0.000001) * 1.04;
  const X = (t) => padL + (t / xEnd) * plotW;
  const Y = (v) => padT + plotH - (Math.min(v, yMax) / yMax) * plotH;

  /* grid + label sumbu Y */
  ctx.textAlign = "right"; ctx.textBaseline = "middle";
  ctx.font = "10.5px JetBrains Mono, Consolas, monospace";
  for (let i = 0; i <= 4; i++) {
    const v = (yMax / 4) * i;
    const y = Y(v);
    ctx.strokeStyle = dark ? "#232a33" : "#e3e8ee";
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
    ctx.fillStyle = dark ? "#8b96a3" : "#5f6b78";
    ctx.fillText((opts.fmtY || ((x) => String(x)))(v), padL - 7, y);
  }

  /* label sumbu X (waktu) */
  const n = xs.length;
  const step = Math.max(1, Math.ceil(n / 7));
  ctx.textAlign = "center"; ctx.textBaseline = "top";
  ctx.fillStyle = dark ? "#8b96a3" : "#5f6b78";
  let lastDrawn = -1;
  for (let i = 0; i < n; i += step) {
    ctx.fillText(fmtTickS(xs[i]), X(xs[i]), h - padB + 8);
    lastDrawn = i;
  }
  if (lastDrawn !== n - 1 && X(xs[n - 1]) < w - padR - 34) {
    ctx.fillText(fmtTickS(xs[n - 1]), X(xs[n - 1]), h - padB + 8);
  }

  /* garis rata-rata (opsional; khusus throughput) */
  if (opts.avgY !== null && opts.avgY !== undefined && isFinite(opts.avgY)) {
    ctx.save();
    ctx.strokeStyle = dark ? "#55606e" : "#9aa5b2";
    ctx.setLineDash([5, 4]); ctx.lineWidth = 1.2;
    ctx.beginPath(); ctx.moveTo(padL, Y(opts.avgY)); ctx.lineTo(w - padR, Y(opts.avgY)); ctx.stroke();
    ctx.restore();
    ctx.fillStyle = dark ? "#8b96a3" : "#5f6b78";
    ctx.font = "10px JetBrains Mono, Consolas, monospace";
    ctx.textAlign = "left"; ctx.textBaseline = "bottom";
    ctx.fillText("rata-rata " + idn(opts.avgY, 2) + " " + (opts.unit || ""), padL + 6, Y(opts.avgY) - 3);
  }

  /* garis data (nilai null = celah garis, bukan nol) */
  const accent = getCss("--accent");
  ctx.save();
  ctx.strokeStyle = accent; ctx.lineWidth = 2; ctx.lineJoin = "round";
  ctx.beginPath();
  let pen = false;
  for (let i = 0; i < n; i++) {
    const v = ys[i];
    if (v === null || v === undefined) { pen = false; continue; }
    const px = X(xs[i]), py = Y(v);
    if (!pen) { ctx.moveTo(px, py); pen = true; } else ctx.lineTo(px, py);
  }
  ctx.stroke();
  ctx.restore();

  /* titik data bila jumlah titik masih sedang */
  if (n <= 60) {
    ctx.fillStyle = accent;
    for (let i = 0; i < n; i++) {
      if (ys[i] === null || ys[i] === undefined) continue;
      ctx.beginPath(); ctx.arc(X(xs[i]), Y(ys[i]), 2.6, 0, Math.PI * 2); ctx.fill();
    }
  }

  cv.__v6meta = { xs, ys, padL, padR, plotW, xEnd, tip: opts.tip };
  bindChartTip(cv);
}

/* ---------- Tooltip grafik (mengikuti tema) ---------- */
function bindChartTip(cv) {
  if (cv.__v6bound) return;
  cv.__v6bound = true;
  cv.addEventListener("mousemove", (e) => {
    const meta = cv.__v6meta;
    if (!meta) { hideChartTip(cv); return; }
    const rect = cv.getBoundingClientRect();
    const px = e.clientX - rect.left;
    const t = ((px - meta.padL) / meta.plotW) * meta.xEnd;
    if (t < 0 || t > meta.xEnd) { hideChartTip(cv); return; }
    let best = 0, bd = Infinity;
    for (let i = 0; i < meta.xs.length; i++) {
      const d = Math.abs(meta.xs[i] - t);
      if (d < bd) { bd = d; best = i; }
    }
    showChartTip(cv, meta.tip(best), px, 10);
  });
  cv.addEventListener("mouseleave", () => hideChartTip(cv));
}
function chartTipEl(cv) {
  let el = cv.parentElement.querySelector(".chart-tip");
  if (!el) {
    el = document.createElement("div");
    el.className = "chart-tip";
    el.hidden = true;
    cv.parentElement.appendChild(el);
  }
  return el;
}
function showChartTip(cv, lines, x, y) {
  const el = chartTipEl(cv);
  el.innerHTML = lines.join("<br>");
  el.hidden = false;
  const wrapW = cv.parentElement.clientWidth;
  const tw = el.offsetWidth;
  el.style.left = Math.min(Math.max(4, x + 14), Math.max(4, wrapW - tw - 4)) + "px";
  el.style.top = y + "px";
}
function hideChartTip(cv) {
  chartTipEl(cv).hidden = true;
}

/* ---------- Tabel Porsi Protokol (dinamis + dapat diurutkan) ---------- */
function renderPorsiTable() {
  const st = window.__porsiState || { baris: [], key: "byte", dir: -1, tersedia: false, alasan: "Tidak ada data protokol." };
  const body = $("#porsiBody");
  if (!st.tersedia || !st.baris.length) {
    body.innerHTML = `<tr><td colspan="5" class="muted">${esc(st.alasan || "Tidak ada data protokol.")}</td></tr>`;
    updatePorsiSortUi();
    return;
  }
  const k = st.key, dir = st.dir;
  const rows = [...st.baris].sort((a, b) => {
    if (k === "protokol") {
      const va = a.protokol.toLowerCase(), vb = b.protokol.toLowerCase();
      return dir * (va < vb ? -1 : va > vb ? 1 : 0);
    }
    const va = k === "paket" ? a.paket : (k === "share" ? a.share_pct : a.byte);
    const vb = k === "paket" ? b.paket : (k === "share" ? b.share_pct : b.byte);
    return dir * (va - vb);
  });
  body.innerHTML = rows.map((r) => {
    const bw = r.bandwidth_bps;
    const shareW = Math.min(100, Math.max(0, r.share_pct));
    return `<tr>
      <td class="proto-cell">${esc(r.protokol)}</td>
      <td class="num">${fmt(r.paket, 0)}</td>
      <td class="num">${fmt(r.byte, 0)}</td>
      <td class="num"><span class="share-track" title="${idn(r.share_pct, 2)}% dari total byte"><span class="share-fill" style="width:${shareW}%"></span></span>${idn(r.share_pct, 2)}%</td>
      <td class="num">${bw === null || bw === undefined ? "—" : fmtBpsIdn(bw)}</td>
    </tr>`;
  }).join("");
  updatePorsiSortUi();
}
function updatePorsiSortUi() {
  const st = window.__porsiState || {};
  $$("#porsiTable th.sortable").forEach((th) => {
    if (!th.__label) th.__label = th.textContent;
    const k = th.getAttribute("data-sort");
    th.textContent = th.__label + (st.tersedia && st.key === k ? (st.dir < 0 ? " ▾" : " ▴") : "");
  });
}
$$("#porsiTable th.sortable").forEach((th) => {
  th.addEventListener("click", () => {
    const st = window.__porsiState;
    if (!st || !st.tersedia) return;
    const k = th.getAttribute("data-sort");
    if (st.key === k) st.dir *= -1;
    else { st.key = k; st.dir = -1; }
    renderPorsiTable();
  });
});

/* ---------- Gambar ulang grafik V6 (tema, resize, navigasi) ---------- */
$("#themeBtn").addEventListener("click", () => {
  if (!$("#v6hasil").hidden && window.__v6last) renderV6Grafik(window.__v6last);
});
let __v6resizeT = null;
window.addEventListener("resize", () => {
  clearTimeout(__v6resizeT);
  __v6resizeT = setTimeout(() => {
    if (!$("#v6hasil").hidden && window.__v6last) renderV6Grafik(window.__v6last);
  }, 180);
});
$$(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    if (btn.dataset.view === "analisis" && window.__v6last && !$("#v6hasil").hidden) {
      requestAnimationFrame(() => renderV6Grafik(window.__v6last));
    }
  });
});

/* ============================================================
   BARU V7 — CONTOH PERHITUNGAN MANUAL (tampilan seperti CMD)
   Data diambil dari /manual/<rid> (hasil analisis aktif).
   Salinan = teks polos siap tempel ke Notepad/dokumen laporan.
   ============================================================ */
let __manualData = null;
let __manualMode = "detail";   /* "detail" = substitusi lengkap; "ringkas" = hasil akhir saja */

/* Pewarnaan murni visual; salinan tetap memakai teks mentah tanpa HTML. */
function cmdHighlight(text) {
  return String(text).split("\n").map((line) => {
    const e = esc(line);
    if (/^HASIL /.test(line)) return `<span class="cmd-res">${e}</span>`;
    if (/^STATUS /.test(line)) return `<span class="cmd-warn">${e}</span>`;
    if (/^\[[1-4]\]/.test(line)) return `<span class="cmd-h">${e}</span>`;
    if (/^MINT QOS ANALYZER|^END OF MANUAL CALCULATION$/.test(line)) return `<span class="cmd-h2">${e}</span>`;
    if (/^(=|-){10,}$/.test(line)) return `<span class="cmd-dim">${e}</span>`;
    return e;
  }).join("\n");
}

function renderCmd() {
  const pre = $("#cmdPre");
  if (!__manualData) return;
  const txt = __manualMode === "detail"
    ? __manualData.detail_semua : __manualData.ringkas_semua;
  pre.innerHTML = cmdHighlight(txt);
}

function cmdSectionText(n) {
  if (!__manualData) return "";
  const map = { 1: "throughput", 2: "loss", 3: "delay", 4: "jitter" };
  const key = map[n];
  return __manualData.bagian[key][__manualMode] || "";
}

function cmdCopyText(txt, label) {
  if (!txt) return;
  const done = () => toast(`${label} disalin — tempel langsung ke Notepad/dokumen laporan.`,
    "ok", "Perhitungan disalin");
  const fallback = () => {
    const ta = document.createElement("textarea");
    ta.value = txt;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); done(); }
    catch (e) { toast("Gagal menyalin otomatis. Blok teks di jendela CMD lalu salin manual.",
      "error", "Salin perhitungan"); }
    ta.remove();
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(done, fallback);
  } else {
    fallback();
  }
}

function loadManualCalc() {
  if (!currentId) return;
  const pre = $("#cmdPre");
  pre.textContent = "Menyusun Contoh Perhitungan Manual dari data hasil analisis aktif...";
  fetch(QB + "/manual/" + currentId)
    .then((r) => r.json())
    .then((j) => {
      if (j.error) {
        __manualData = null;
        pre.textContent = "ERROR: " + j.error;
        $("#cmdNotes").innerHTML = `<li>${esc(j.error)}</li>`;
        return;
      }
      __manualData = j;
      renderCmd();
      $("#cmdNotes").innerHTML = (j.catatan || [])
        .map((t) => `<li>${esc(t)}</li>`).join("");
    })
    .catch(() => {
      pre.textContent = "ERROR: Tidak dapat menghubungi server untuk Contoh Perhitungan Manual.";
    });
}

$("#cmdToggle").addEventListener("click", () => {
  __manualMode = __manualMode === "detail" ? "ringkas" : "detail";
  $("#cmdToggle").textContent = __manualMode === "detail"
    ? "Sembunyikan detail" : "Tampilkan detail";
  renderCmd();
});
$("#cmdCopyAll").addEventListener("click", () => {
  cmdCopyText(__manualMode === "detail" ? __manualData.detail_semua
    : __manualData.ringkas_semua, "Seluruh perhitungan");
});
$("#cmdCopy1").addEventListener("click", () => cmdCopyText(cmdSectionText(1), "Perhitungan Throughput"));
$("#cmdCopy2").addEventListener("click", () => cmdCopyText(cmdSectionText(2), "Perhitungan Packet Loss"));
$("#cmdCopy3").addEventListener("click", () => cmdCopyText(cmdSectionText(3), "Perhitungan Delay"));
$("#cmdCopy4").addEventListener("click", () => cmdCopyText(cmdSectionText(4), "Perhitungan Jitter"));


/* ============================================================
   REVISI V11 — MONITORING QoS REALTIME DIHAPUS
   Modul window.MON (gauge TIPHON realtime, polling status, grafik
   realtime, tabel riwayat, perangkat IoT & status Normal/Anomali,
   sesi tersimpan, laporan PDF monitoring) dihapus seluruhnya bersama
   fitur Monitoring QoS Realtime pada modul QoS Analyzer. Seluruh fitur
   lain (analisis file, dashboard hasil, detail perhitungan, tabel data,
   matriks, referensi, contoh perhitungan manual)
   dipertahankan tanpa perubahan perilaku.
   ============================================================ */

