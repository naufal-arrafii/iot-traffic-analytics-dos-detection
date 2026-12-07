# DESIGN.md — Design System MINT QoS Analyzer V8

Dokumen ini adalah arah desain resmi V8. Semua halaman wajib memakai sistem di bawah
agar identitas visual konsisten. V8 adalah redesign UI/UX saja: algoritma, rumus,
endpoint, dan struktur data backend V7 tidak berubah.

## 1. Konsep Visual

**Nama konsep: "NOC Graphite".** Tampilan mengacu pada karakter Network Operations
Center (NOC) dan aplikasi network performance analytics profesional: permukaan
graphite gelap bertingkat, satu aksen cyan yang dipakai terukur, angka teknis selalu
monospace, dan hierarki yang tenang untuk analisis data dalam waktu lama.

Identitas ini dibuat khusus untuk MINT QoS Analyzer, bukan tiruan dashboard populer.
Ciri khasnya:

- Sidebar graphite gelap permanen dengan nomor menu monospace (01 sampai 10).
- Nilai QoS, IP, timestamp, dan nama file selalu tampil dengan JetBrains Mono.
- Status dinilai dengan warna fungsional (hijau, kuning, merah), bukan hiasan.
- Aksen cyan hanya untuk elemen interaktif dan data aktif, tidak untuk seluruh halaman.

## 2. Palet Warna

Netral (tidak dihitung sebagai warna core) dan satu aksen cyan, ditambah tiga warna
status. Total warna aktif: 1 aksen + 3 status. (R-29: maksimum 2-3 warna core + 1 aksen.)

### Tema Gelap (default)

| Token | Nilai | Peran |
|---|---|---|
| `--bg` | `#101418` | Latar halaman (graphite) |
| `--bg2` | `#14181d` | Permukaan sekunder (nested, baris tabel) |
| `--card` | `#171b21` | Permukaan kartu/panel |
| `--line` | `#262d35` | Border utama |
| `--line2` | `#333b45` | Border kuat (input, hover) |
| `--text` | `#e6eaee` | Teks utama (kontras 13:1 di atas `--card`) |
| `--muted` | `#9aa5b2` | Teks sekunder (kontras 6,4:1 di atas `--card`) |
| `--accent` | `#22d3ee` | Aksen cyan: tombol primer, garis grafik, indikator aktif |
| `--accent-text` | `#67e8f9` | Teks berwarna aksen di permukaan gelap (kontras 9:1) |
| `--accent-soft` | `rgba(34,211,238,.10)` | Latar tint aksen |
| `--on-accent` | `#04222b` | Teks di atas isian cyan (kontras 10:1) |
| `--ok` | `#4ade80` | Status normal |
| `--warn` | `#fbbf24` | Status peringatan |
| `--bad` | `#f87171` | Status anomali/gagal |
| `--side-bg` | `#0b0e11` | Latar sidebar (lebih gelap dari konten) |

### Tema Terang

| Token | Nilai | Peran |
|---|---|---|
| `--bg` | `#f3f5f7` | Latar halaman |
| `--bg2` | `#eef1f4` | Permukaan sekunder |
| `--card` | `#ffffff` | Kartu/panel |
| `--line` | `#e2e7ec` | Border utama |
| `--line2` | `#cfd6dd` | Border kuat |
| `--text` | `#1a2129` | Teks utama |
| `--muted` | `#5c6873` | Teks sekunder (kontras 5,5:1 di atas putih) |
| `--accent` | `#0ea5e9` | Aksen cyan untuk isian/garis |
| `--accent-text` | `#0e7490` | Teks/link aksen di permukaan terang (kontras 4,9:1) |
| `--on-accent` | `#04222b` | Teks di atas isian cyan |

**Alasan keputusan warna (R-31):**

- Graphite gelap, bukan hitam pekat: ruang analisis data lama lebih nyaman, layar NOC
  memang gelap netral, dan permukaan bertingkat memberi hierarki tanpa shadow.
- Cyan/teal terukur: satu-satunya aksen, dipakai untuk elemen interaktif dan data aktif;
  membedakan V8 dari dashboard hijau V7 dan dari skema biru-ungu generik.
- Sidebar tetap gelap di kedua tema: anchor identitas "konsol NOC" dan teks sidebar
  selalu kontras tanpa styling ganda.
- Warna status hanya ada tiga dan hanya dipakai untuk arti (pill kategori, error, warning),
  bukan dekorasi; hijau kuning merah adalah konvensi monitoring.

## 3. Typography

| Peran | Font | Catatan |
|---|---|---|
| UI umum | `Inter`, fallback `Segoe UI`, `system-ui`, `Arial` | Variabel latin (400-800) dibundel lokal |
| Data teknis | `JetBrains Mono`, fallback `Consolas`, `Cascadia Mono`, `Courier New` | Nomor, IP, timestamp, nama file, rumus, CMD |

Dibundel sebagai woff2 di `static/fonts/` sehingga tetap offline tanpa dependency baru.
Fallback tetap rapi bila woff2 tidak termuat.

**Alasan (R-06/R-31):** diminta eksplisit pada arah desain V8; monospace menyatukan
lebar digit sehingga kolom angka QoS sejajar vertikal (keterbacaan data, bukan estetika
"terminal"); Inter dipilih karena netral, padat, dan nyaman dibaca lama.

Skala ukuran (desktop): 11 (label kecil uppercase), 12/12.5 (hint, caption), 13 (body
sekunder), 14.5 (body), 15.5 (judul section), 18 (judul halaman), 26-30 (hero H1 dan
angka statistik besar). Heading sengaja tidak besar agar data yang menjadi fokus.

## 4. Spacing dan Layout

- Grid 4px. Padding kartu 20px, konten 28-32px, jarak antar kartu 16px.
- Konten maksimum 1120px di tengah; sidebar 248px sticky full height.
- Struktur: sidebar (navigasi 10 menu, tema, kredit) + konten per halaman.
- Desktop prioritas; breakpoint 960px (sidebar menjadi header horizontal) dan 520px
  (satu kolom). Menyalin perilaku responsif V7, hanya dirapikan.

**Alasan:** jarak longgar mengurangi kepadatan form analisis; lebar maksimum menjaga
panjang baris teks tetap terbaca (65-75 karakter).

## 5. Komponen

### Kartu
- Latar `--card`, border 1px `--line`, radius 12px, tanpa shadow default.
- Shadow hanya untuk elemen mengambang: toast, tooltip grafik (elevation marker).
- Kartu tidak dipakai di semua tempat; teks berjalan tetap polos.

### Tombol
- Primer: isian `--accent`, teks `--on-accent`, radius 8px, weight 600. Satu tombol
  primer per aksi utama (Analisis QoS, Analisis Pengujian MQTT, Simpan Konfigurasi).
- Sekunder: latar transparan `--bg2`, border `--line2`; hover border aksen.
- Ukuran konsisten: tinggi 40px normal, 32px varian `sm`.
- `:disabled`: opacity .55 + `cursor: not-allowed`.
- Focus visible: outline 2px `--accent` offset 2px (semua elemen interaktif, R-32).
- Ikon pada tombol berfungsi (unduh, buka PDF) memakai SVG inline 14-16px, bukan emoji.

### Pill status (fungsional, bukan dekorasi)
`p-great` hijau, `p-good` hijau lembut, `p-mid` kuning, `p-bad` merah, `p-wait` netral
abu, `p-out` netral bergaris putus-putus (di luar rentang / indikator). Radius penuh
hanya untuk badge status ini; elemen lain tidak berbentuk pill (R-11).

### Tabel
- Header: 11px uppercase, monospace, warna `--muted`, latar `--bg2`, sticky.
- Baris: pemisah `--line`; hover `--bg2` (bukan tint aksen agar tabel tenang).
- Sel angka (`td.num`): monospace, rata kanan, `tabular-nums`.
- Kolom Share (%) memakai bar mini `share-track` dengan isian aksen.

### Form
- Input/select: latar `--bg2`, border `--line2`, radius 8px, tinggi 40px.
- Focus: border aksen + outline 2px aksen transparan.
- Label 12.5px weight 600; hint 12px `--muted`; dropzone dashed dengan ikon SVG.

### Grafik
- Canvas tetap murni (tanpa library baru, tetap offline), warna diganti ke sistem V8:
  grid `#232a33` (gelap) / `#e3e8ee` (terang), teks sumbu `#8b96a3` / `#5f6b78`,
  garis data memakai `--accent`, rata-rata dashed `--muted`, batang QoS 0 abu netral
  dan QoS 1 aksen cyan.
- Tooltip (`chart-tip`): kartu kecil ber-shadow (satu-satunya elevation bersama toast).
- Label sumbu, skala, dan legend tetap seperti V7; hanya gaya visual yang berubah.

### CMD Contoh Perhitungan Manual
Dipertahankan persis sesuai spesifikasi V7 (jendela Command Prompt): latar `#0c0c0c`,
teks `#cccccc`, monospace, hasil akhir `.cmd-res` hijau terminal `#16c60c`, `.cmd-warn`
kuning, judul bagian terang, pemisah redup. Bagian ini sengaja tidak mengikuti tema
utama karena meniru tampilan CMD Windows asli.

### Sidebar
- Latar `--side-bg` permanen gelap; nomor menu monospace 10px.
- Item aktif: latar tint aksen + garis 2px aksen di tepi kiri + teks terang.
- Grup label uppercase kecil (Utama, Hasil Analisis, Sistem).
- Ikon tema (matahari/bulan) memakai SVG inline.

### Toast
Kartu gelap ber-shadow dengan strip status di kiri (hijau/merah/cyan) dan ikon bulat.
Animasi slide halus 0.25s; hilang otomatis 7 detik.

## 6. Ikon

SVG inline stroke 1.7-1.8, `currentColor`, ukuran 14-22px, satu keluarga geometri
(sudut membulat ringan). Emojis pada navigasi, tombol, slot unggah, dan kartu pintasan
V7 diganti ikon SVG konsisten: upload, grafik garis, sinyal radio, gear, buku, dokumen,
inbox, folder, unduh, tautan luar, matahari, bulan, silang. **Alasan (R-04):** emoji
bercampur gaya di setiap OS dan terlihat generik; SVG monokrom mengikuti warna teks
dan terlihat sebagai satu sistem. Ikon berfungsi menandai aksi/objek, bukan hiasan.

## 7. Motion

- Tingkat: hover state + transisi warna 0.12-0.15s + fade perpindahan halaman 0.18s.
- Tidak ada animasi scroll, parallax, glow berdenyut (float pulse V7 dihilangkan).
- Spinner tetap ada untuk proses nyata (upload, unduh, parsing MQTT).
- `prefers-reduced-motion: reduce` mematikan seluruh animasi/transisi (R-39).

## 8. Responsiveness

- >= 960px: sidebar kiri + konten maks 1120px.
- <= 960px: sidebar menjadi header horizontal; grid statistik 2 kolom; kartu metrik
  1 kolom; toast selebar layar (menyalin aturan responsif V7 yang sudah diuji).
- <= 520px: statistik 1 kolom, teks hero 26px, nilai metrik 26px.
- Target sentuh minimal 40px tinggi kontrol; tabel scroll horizontal di dalam wrapper.

## 9. Hal yang Sengaja Tidak Diubah

- Semua ID elemen, class yang dirujuk JavaScript, `data-*` attribute, dan endpoint.
- Rumus, kategori TIPHON, struktur JSON `/analyze`, `/mqtt/analyze`, `/manual`, export.
- Teks substansi (penjelasan metode, catatan keterbatasan, referensi) karena merupakan
  copy produk yang sudah disepakati pada V5-V7; redesign hanya menyasar gaya tampilan.
- Key localStorage tema `mint-theme-v4` agar preferensi pengguna V7 tetap terbaca.
- Jendela CMD (hitam pekat) menurut spesifikasi fitur V7.
