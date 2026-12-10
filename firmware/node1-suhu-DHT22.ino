/*
 * ================================================================
 *  MINT — Node 1 : SUHU (ESP32 DevKit V1 + DHT22)  [FIRMWARE v9.3.3-ATK]
 * ----------------------------------------------------------------
 *  Topik data    : iot/suhu -> {"device":"ESP32-1","sensor":"DHT22",...}
 *  Topik status  : iot/suhu/status -> "online" (retain) / "offline" (LWT)
 *  Topik perintah: iot/cmd/suhu (khusus node ini) & iot/cmd/all (semua node)
 *  IP statis     : 192.168.7.102  (registry devices.json v9)
 *  Broker        : 192.168.7.101 : 1883 (laptop server, Mosquitto)
 *
 *  BARU v9.3.3-ATK — MODE SERANGAN TERKONTROL DARI NODE.
 *  Melengkapi jobdesk "IoT Endpoint & Traffic Generation" (Tabel 3.2
 *  proposal) dan deliverable (b): firmware ESP32 sebagai generator
 *  anomali DoS — sebelumnya S1-S4 hanya bisa dari laptop (attack_sim.py).
 *
 *   CARA PAKAI — pilih salah satu:
 *   A. SERIAL MONITOR Arduino IDE (115200, line ending = Newline):
 *        STATUS              -> tampilkan mode + statistik serangan
 *        NORMAL / STOP       -> kembali ke mode normal (baseline 10 dtk)
 *        S1 [dtk] [rate]     -> flooding    (default 60 dtk @ 100 msg/dtk)
 *        S1N [jumlah] [rate] -> flooding N pesan (default 10.000 @ 100/dtk;
 *                               maks 500.000; berhenti otomatis saat tercapai)
 *        S2 [dtk] [burst]    -> message burst (default 90 dtk; 50 pesan per
 *                               gelombang, maks 2.000; jeda acak 5-15 dtk)
 *        S3 [dtk] [KB]       -> payload oversized (default 60 dtk @ 8 KB
 *                               per pesan, 1 pesan/dtk)
 *        S4 [dtk] [rate]     -> flooding topik node ini (default 10 dtk
 *                               @ 50 msg/dtk) — utk S4 multi-device kirim
 *                               perintah yang sama ke SEMUA node (lihat B)
 *        contoh ketik:  S1 60   |   S1 120 150   |   S3 60 8   |   S2 90 200   |   S1N 20000 200
 *   B. TOPIK PERINTAH MQTT (tanpa kabel — node cukup dialiri daya):
 *        mosquitto_pub -h 192.168.7.101 -t iot/cmd/suhu -m "S1:60"
 *        mosquitto_pub -h 192.168.7.101 -t iot/cmd/all  -m "S4:10"
 *      (pemisah spasi ATAU titik dua sama saja; JANGAN pakai -r/retain
 *       agar perintah tidak terulang setiap reconnect)
 *
 *   PENGAMAN ETIKA & STABILITAS:
 *    - durasi serangan dibatasi otomatis MAKS 600 dtk (v9.3.3) lalu kembali NORMAL
 *    - perintah serangan DITOLAK bila MQTT belum tersambung
 *    - payload serangan kecil bertanda "atk":1 -> filter Wireshark:
 *        mqtt contains "atk":1
 *      (memisahkan paket serangan dari baseline — ground truth jelas utk
 *       penyusunan dataset berlabel)
 *    - saat serangan selesai, statistik tercetak di Serial Monitor
 *      (pesan terkirim / gagal / rate efektif) — angka ini langsung
 *      bisa dipakai di laporan Bab 6 dan dicocokkan dengan hasil pcap
 *    - parameter default SAMA PERSIS dengan scripts/attack_sim.py
 *      v9.3.3: durasi maks 600 dtk; rate maks 1000; S2 burst diatur
 *      (maks 2.000/gelombang); mode baru S1N = serang N pesan langsung.
 *      (S1: 100 msg/dtk 60 dtk; S1N: 10.000 pesan; S2: burst 50, maks 2.000;
 *       S3: payload besar tiap detik; S4: 50 msg/dtk 10 dtk)
 *      sehingga threshold & analyzer tidak perlu diubah.
 *
 *  PERBAIKAN v9.1 (semua dipertahankan): IP statis sesuai devices.json,
 *  kredensial WiFi satu sumber kebenaran, fallback DHCP bila IP statis
 *  gagal, WiFi.setSleep(false), self-healing (WiFi >60 dtk -> reconnect;
 *  MQTT >5 menit -> ESP.restart()), LWT retained, diagnostik rc MQTT,
 *  dan interval 10 dtk selaras kalibrasi threshold v9.
 *
 *  Library (Arduino IDE > Library Manager):
 *    - PubSubClient (Nick O'Leary)
 *    - "DHT sensor library" (Adafruit) + "Adafruit Unified Sensor"
 *  Board: "ESP32 Dev Module" | Upload 921600 | Serial Monitor 115200
 * ================================================================
 */

// ---------------------- KONFIGURASI (EDIT INI) ----------------------
const char* WIFI_SSID  = "MINT-LAB";       // <-- GANTI: nama WiFi lab
const char* WIFI_PASS  = "mintlab2026";    // <-- GANTI: password WiFi lab

IPAddress NODE_IP  (192, 168, 7, 102);     // ESP32-1 (devices.json)
IPAddress NODE_GW  (192, 168, 7, 1);       // gateway = router
IPAddress NODE_MASK(255, 255, 255, 0);
IPAddress NODE_DNS (192, 168, 7, 1);

const char* MQTT_HOST = "192.168.7.101";   // laptop server (broker)
const int   MQTT_PORT = 1883;

const char* TOPIC_DATA     = "iot/suhu";
const char* TOPIC_STATUS   = "iot/suhu/status";
const char* TOPIC_CMD      = "iot/cmd/suhu";   // perintah khusus node ini
const char* TOPIC_CMD_ALL  = "iot/cmd/all";    // perintah semua node (S4)
const char* CLIENT_ID      = "mint-node1-suhu";

const uint32_t INTERVAL_MS = 10000UL;      // baseline 10 dtk (threshold v9)

const uint8_t PIN_DHT = 4;                 // DATA DHT22
const uint8_t PIN_LED = 2;                 // LED bawaan DevKit

// ------------------- konfigurasi mode serangan ----------------------
const uint16_t ATK_MAX_DURASI = 600;         // detik — batas etika uji (v9.3.3)
const uint16_t ATK_RATE_MAX   = 1000;        // msg/dtk maksimum (laju nyata
                                            // ESP32 ±200-400/dtk; 1000 = penuh)
const uint16_t ATK_S2_BURST_DEF = 50;        // S2: pesan per gelombang burst
const uint16_t ATK_S2_BURST_MAX = 2000;      // S2: maks pesan per gelombang
const uint32_t ATK_MAX_JUMLAH   = 500000UL;  // S1N: maks total pesan sekali jalan
const uint16_t ATK_S3_KB_DEF  = 8;           // node tanpa PSRAM: 8 KB/pesan
const size_t   ATK_BUF        = 9 * 1024;    // buffer MQTT (8 KB + header)
// ---------------------------------------------------------------------

#include <WiFi.h>
#include <PubSubClient.h>
#include <DHT.h>
#include <esp_system.h>                     // esp_random() utk benih acak

#define DHTTYPE DHT22
DHT dht(PIN_DHT, DHTTYPE);
WiFiClient net;
PubSubClient mqtt(net);

bool     pakaiStatis = true;      // false bila sudah jatuh ke DHCP
uint32_t tWiFiDown = 0, tMqttDown = 0, tCobaMqtt = 0, lastPub = 0;

/* ------------------------ state mode serangan ---------------------- */
enum ModeSerangan { MD_NORMAL, MD_BANJIR, MD_BURST, MD_OVERSIZE };
ModeSerangan mode = MD_NORMAL;

uint32_t atk_t0 = 0, atk_dur = 0, atk_lastMsg = 0;
uint16_t atk_rate = 100, atk_kb = ATK_S3_KB_DEF;
uint32_t atk_kirim = 0, atk_gagal = 0;
uint16_t atk_burstSisa = 0;      // sisa pesan pada burst S2 yang berjalan
uint32_t atk_burstBerikut = 0;   // waktu mulai burst S2 berikutnya
uint16_t atk_burstN       = ATK_S2_BURST_DEF; // S2: besar burst aktif (v9.3.3)
uint32_t atk_target       = 0;   // S1N: 0 = mode durasi; >0 = target pesan
String   atk_payload;            // payload S3 (dibangun sekali di awal)

// statistik serangan terakhir (ditampilkan perintah STATUS)
uint32_t st_kirim = 0, st_gagal = 0, st_durasi = 0;
String   st_nama  = "-";

String barisSerial = "";         // akumulator perintah dari Serial Monitor

void setLED(bool nyala) { digitalWrite(PIN_LED, nyala ? HIGH : LOW); }

/* ---------- WiFi: statis -> fallback DHCP -> auto-reconnect ---------- */
void sambungkanWiFi() {
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);                       // MQTT responsif (fix v9.1)
  if (pakaiStatis) WiFi.config(NODE_IP, NODE_GW, NODE_MASK, NODE_DNS);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.printf("[WiFi] menyambung ke \"%s\" (%s) ", WIFI_SSID,
                pakaiStatis ? "IP statis" : "DHCP");
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000UL) {
    delay(250); Serial.print(".");
  }
  if (WiFi.status() == WL_CONNECTED) {
    Serial.printf(" OK — IP: %s\n", WiFi.localIP().toString().c_str());
    if (!pakaiStatis)
      Serial.println("[WiFi] CATAT: IP DHCP di atas, perbarui devices.json");
  } else if (pakaiStatis) {
    Serial.println("\n[WiFi] GAGAL dengan IP statis (bentrok?) — coba DHCP...");
    pakaiStatis = false;
    WiFi.disconnect(true, true);              // hapus konfigurasi statis
    delay(300);
    sambungkanWiFi();                         // ulangi lewat DHCP
  } else {
    Serial.println("\n[WiFi] masih gagal — cek SSID/password, ulangi nanti");
  }
}

/* ---------- MQTT: LWT + langganan topik perintah + diagnostik ------- */
bool sambungkanMQTT() {
  Serial.printf("[MQTT] menyambung ke %s:%d ... ", MQTT_HOST, MQTT_PORT);
  if (mqtt.connect(CLIENT_ID, TOPIC_STATUS, 0, true, "offline")) {
    mqtt.publish(TOPIC_STATUS, "online", true);   // lahir sebagai online
    mqtt.subscribe(TOPIC_CMD);                    // perintah khusus node ini
    mqtt.subscribe(TOPIC_CMD_ALL);                // perintah serentak (S4)
    Serial.println("TERHUBUNG (LWT aktif, perintah aktif)");
    lastPub = millis() - INTERVAL_MS;             // kirim data pertama SEGERA
    return true;
  }
  int rc = mqtt.state();
  Serial.printf("\n[MQTT] gagal rc=%d — ", rc);
  if      (rc == -2) Serial.println("broker tidak terjangkau: cek IP broker/"
                                    "Mosquitto jalan/ping 192.168.7.101");
  else if (rc == -3) Serial.println("koneksi TCP terputus");
  else if (rc == -4) Serial.println("timeout: sinyal WiFi lemah/broker sibuk");
  else               Serial.println("periksa jaringan & broker");
  return false;
}

/* ---------- Perawatan koneksi: dipanggil tiap loop ---------- */
void rawatKoneksi() {
  uint32_t kini = millis();

  if (WiFi.status() != WL_CONNECTED) {
    setLED(false);
    if (tWiFiDown == 0) tWiFiDown = kini;
    if (kini - tWiFiDown > 60000UL) {            // self-healing WiFi
      Serial.println("[WiFi] terputus >60 dtk — menyambung ulang...");
      tWiFiDown = 0;
      sambungkanWiFi();
    }
    return;                                      // tanpa WiFi tak ada MQTT
  }
  tWiFiDown = 0;

  if (!mqtt.connected()) {
    setLED(false);
    if (tMqttDown == 0) tMqttDown = kini;
    if (kini - tMqttDown > 300000UL) {           // self-healing total
      Serial.println("[MQTT] mati >5 menit — me-restart ESP32...");
      ESP.restart();
    }
    if (kini - tCobaMqtt >= 3000UL) {            // coba tiap 3 dtk
      tCobaMqtt = kini;
      if (sambungkanMQTT()) tMqttDown = 0;
    }
    return;
  }
  tMqttDown = 0;
  setLED(true);
  mqtt.loop();       // juga memproses pesan masuk topik perintah
}

/* ==================== BLOK SERANGAN (v9.3.3-ATK) ====================
 * Salin blok ini (+ konfigurasi TOPIC_CMD* & pemanggilan bacaSerial/
 * setCallback/setBufferSize) ke firmware node lain untuk memporting:
 * ganti TOPIC_CMD menjadi iot/cmd/jarak (node 2) / iot/cmd/cahaya (node 4)
 * ==================================================================== */

const char* namaMode() {
  switch (mode) {
    case MD_BANJIR:   return "SERANGAN S1/S4 (flooding)";
    case MD_BURST:    return "SERANGAN S2 (message burst)";
    case MD_OVERSIZE: return "SERANGAN S3 (payload oversized)";
    default:          return "NORMAL (baseline 10 dtk)";
  }
}

void tampilkanStatus() {
  Serial.println("-------------------- STATUS NODE 1 --------------------");
  Serial.printf("Mode     : %s\n", namaMode());
  Serial.printf("WiFi     : %s (RSSI %d dBm)\n",
                WiFi.localIP().toString().c_str(), WiFi.RSSI());
  Serial.printf("MQTT     : %s | broker %s:%d\n",
                mqtt.connected() ? "TERHUBUNG" : "PUTUS",
                MQTT_HOST, MQTT_PORT);
  Serial.printf("Uptime   : %lu dtk\n", (unsigned long)(millis() / 1000UL));
  if (mode != MD_NORMAL)
    Serial.printf("Serangan : berjalan — %lu/%lu dtk, %lu terkirim, "
                  "%lu gagal\n",
                  (unsigned long)((millis() - atk_t0) / 1000UL),
                  (unsigned long)(atk_dur / 1000UL),
                  (unsigned long)atk_kirim, (unsigned long)atk_gagal);
  Serial.printf("Terakhir : %s — %lu terkirim, %lu gagal, %lu dtk\n",
                st_nama.c_str(), (unsigned long)st_kirim,
                (unsigned long)st_gagal, (unsigned long)st_durasi);
  Serial.println("Perintah : S1 [dtk] [rate] | S1N [jumlah] [rate] | S2 [dtk] [burst] | S3 [dtk] [KB] |");
  Serial.println("           S4 [dtk] [rate] | NORMAL | STATUS");
  Serial.println("           (Serial Monitor ini / topik iot/cmd/suhu /");
  Serial.println("            iot/cmd/all)");
  Serial.println("--------------------------------------------------------");
}

void mulaiSerangan(ModeSerangan m, uint16_t dtk, uint16_t rate, uint16_t kb,
                   uint32_t jumlah, uint16_t burst, const char* nama) {
  if (!mqtt.connected()) {
    Serial.println("[ATK] DITOLAK — MQTT belum tersambung, perintah diabaikan");
    return;
  }
  if (dtk < 1)              dtk = 1;
  if (dtk > ATK_MAX_DURASI) dtk = ATK_MAX_DURASI;   // pengaman etika
  if (rate < 1)             rate = 1;
  if (rate > ATK_RATE_MAX)  rate = ATK_RATE_MAX;
  if (burst < 1)                burst = ATK_S2_BURST_DEF;
  if (burst > ATK_S2_BURST_MAX) burst = ATK_S2_BURST_MAX;
  if (jumlah > ATK_MAX_JUMLAH)  jumlah = ATK_MAX_JUMLAH;

  mode        = m;
  atk_t0      = millis();
  atk_dur     = (uint32_t)dtk * 1000UL;
  atk_rate    = rate;
  atk_kb      = kb;
  atk_kirim   = 0;
  atk_gagal   = 0;
  atk_lastMsg = 0;
  atk_burstN       = burst;               // v9.3.3: besar burst diatur
  atk_target       = jumlah;              // v9.3.3: S1N (>0 = target pesan)
  atk_burstSisa    = (m == MD_BURST) ? burst : 0;  // burst pertama langsung
  atk_burstBerikut = 0;

  if (m == MD_OVERSIZE) {          // bangun payload besar SEKALI di awal
    atk_payload = "";
    atk_payload.reserve((size_t)kb * 1024UL);
    for (uint32_t i = 0; i < (uint32_t)kb * 1024UL; i++)
      atk_payload += (char)random('A', 'Z' + 1);
  }

  Serial.println();
  Serial.println("[ATK] ==================================================");
  Serial.printf("[ATK]  MULAI %s — %u dtk", nama, (unsigned)dtk);
  if (m == MD_BANJIR)   Serial.printf(" @ %u msg/dtk", (unsigned)rate);
  if (m == MD_OVERSIZE) Serial.printf(" @ %u KB/pesan", (unsigned)kb);
  if (atk_target > 0) Serial.printf(" — target %lu pesan",
                                    (unsigned long)atk_target);
  if (m == MD_BURST)  Serial.printf(" — %u pesan/gelombang",
                                    (unsigned)atk_burstN);
  Serial.println();
  Serial.println("[ATK]  HANYA utk jaringan lab terisolasi MINT (etika uji)");
  Serial.println("[ATK]  Otomatis berhenti & kembali NORMAL saat selesai.");
  Serial.println("[ATK] ==================================================");
}

void selesaiSerangan() {
  uint32_t durasi = (millis() - atk_t0) / 1000UL;
  if (durasi == 0) durasi = 1;
  st_kirim  = atk_kirim;
  st_gagal  = atk_gagal;
  st_durasi = durasi;
  st_nama   = (mode == MD_BANJIR)   ? "S1/S4 flooding"
            : (mode == MD_BURST)    ? "S2 burst"
            : (mode == MD_OVERSIZE) ? "S3 oversized" : "-";
  Serial.printf("\n[ATK SELESAI] %lu pesan terkirim, %lu gagal, %lu dtk "
                "-> efektif %.1f msg/dtk\n",
                (unsigned long)atk_kirim, (unsigned long)atk_gagal,
                (unsigned long)durasi, atk_kirim / (float)durasi);
  Serial.println("[ATK] Node kembali NORMAL. Cek dashboard PPS/Anomali dan "
                 "notifikasi Telegram.\n");
  mode = MD_NORMAL;
  atk_payload = "";                       // bebaskan RAM
  lastPub = millis() - INTERVAL_MS;       // kirim data normal SEGERA
}

/* Satu pesan serangan kecil (S1/S2/S4): nilai acak + penanda "atk":1 */
void kirimPesanSerangan() {
  char buf[128];
  int suhuX10   = random(800, 1000);      // 80.0 - 99.9 C (palsu)
  int lembabX10 = random(400, 900);       // 40.0 - 89.9 %
  snprintf(buf, sizeof(buf),
           "{\"device\":\"ESP32-1\",\"sensor\":\"DHT22\","
           "\"suhu_c\":%d.%d,\"kelembaban_pct\":%d.%d,"
           "\"seq\":%lu,\"atk\":1}",
           suhuX10 / 10, suhuX10 % 10, lembabX10 / 10, lembabX10 % 10,
           (unsigned long)(atk_kirim + 1));
  if (mqtt.publish(TOPIC_DATA, buf)) {
    atk_kirim++;
    setLED(!digitalRead(PIN_LED));        // LED kedip cepat = sedang menyerang
  } else {
    atk_gagal++;
  }
}

/* S1 / S4 : flooding dengan rate konstan */
void loopBanjir() {
  uint32_t kini = millis();
  if (atk_target > 0 && atk_kirim + atk_gagal >= atk_target) {
    selesaiSerangan();                   // S1N: jumlah pesan tercapai
    return;
  }
  if (kini - atk_t0 >= atk_dur) { selesaiSerangan(); return; }
  uint32_t jeda = 1000UL / atk_rate;
  if (jeda == 0) jeda = 1;
  if (kini - atk_lastMsg >= jeda) {
    atk_lastMsg = kini;
    kirimPesanSerangan();
  }
}

/* S2 : burst N pesan kilat lalu jeda acak 5-15 dtk, berulang s.d. durasi habis */
void loopBurst() {
  uint32_t kini = millis();
  if (kini - atk_t0 >= atk_dur) { selesaiSerangan(); return; }
  if (atk_burstSisa > 0) {
    kirimPesanSerangan();
    if (--atk_burstSisa == 0)
      atk_burstBerikut = kini + random(5000, 15000);
    delay(2);                            // ledakkan burst secepatnya
  } else if (atk_burstBerikut != 0 && kini >= atk_burstBerikut) {
    atk_burstSisa    = atk_burstN;
    atk_burstBerikut = 0;
  }
}

/* S3 : satu payload besar (KB) setiap detik */
void loopOversize() {
  uint32_t kini = millis();
  if (kini - atk_t0 >= atk_dur) { selesaiSerangan(); return; }
  if (atk_lastMsg == 0 || kini - atk_lastMsg >= 1000UL) {
    atk_lastMsg = kini;
    if (mqtt.publish(TOPIC_DATA, atk_payload.c_str())) {
      atk_kirim++;
      setLED(!digitalRead(PIN_LED));
    } else {
      atk_gagal++;
      Serial.printf("[ATK S3] publish GAGAL (total gagal %lu) — cek buffer "
                    "firmware / message_size mosquitto\n",
                    (unsigned long)atk_gagal);
    }
  }
}

/* Parser perintah — dipakai bersama oleh Serial Monitor & topik perintah.
   Format: "S1 60 100" / "S1:60:100" / "NORMAL" / "STATUS"               */
void jalankanPerintah(String cmd, const char* sumber) {
  cmd.trim();
  if (cmd.length() == 0) return;
  cmd.replace(':', ' ');                 // "S1:60" -> "S1 60"
  cmd.trim();
  cmd.toUpperCase();

  int p = cmd.indexOf(' ');
  String kode = (p > 0) ? cmd.substring(0, p) : cmd;
  long a1 = 0, a2 = 0;
  if (p > 0) {
    int q = cmd.indexOf(' ', p + 1);
    a1 = cmd.substring(p + 1, (q > 0) ? q : (int)cmd.length()).toInt();
    if (q > 0) a2 = cmd.substring(q + 1).toInt();
  }
  Serial.printf("[CMD] dari %s: %s\n", sumber, cmd.c_str());

  if (kode == "STATUS") {
    tampilkanStatus();
  } else if (kode == "NORMAL" || kode == "STOP") {
    if (mode != MD_NORMAL) selesaiSerangan();
    else Serial.println("[CMD] node memang sudah NORMAL");
  } else if (kode == "S1") {
    mulaiSerangan(MD_BANJIR, (a1 > 0) ? a1 : 60, (a2 > 0) ? a2 : 100,
                  0, 0, ATK_S2_BURST_DEF,
                  "S1 high-frequency publish (flooding)");
  } else if (kode == "S1N") {
    uint32_t jumlah = (a1 > 0) ? (uint32_t)a1 : 10000UL;  // total pesan
    uint16_t rt     = (a2 > 0) ? (uint16_t)a2 : 100;      // msg/dtk
    uint16_t dtk    = (uint16_t)(jumlah / rt + 15);       // jendela+margin
    mulaiSerangan(MD_BANJIR, dtk, rt, 0, jumlah, ATK_S2_BURST_DEF,
                  "S1N flooding berbasis jumlah paket");
  } else if (kode == "S4") {
    mulaiSerangan(MD_BANJIR, (a1 > 0) ? a1 : 10, (a2 > 0) ? a2 : 50,
                  0, 0, ATK_S2_BURST_DEF, "S4 flooding topik node ini");
  } else if (kode == "S2") {
    mulaiSerangan(MD_BURST, (a1 > 0) ? a1 : 90, 0, 0, 0,
                  (a2 > 0) ? a2 : ATK_S2_BURST_DEF,
                  "S2 message burst (jeda acak 5-15 dtk)");
  } else if (kode == "S3") {
    uint16_t kb = (a2 > 0) ? a2 : ATK_S3_KB_DEF;
    if (kb > (ATK_BUF / 1024) - 1) kb = (ATK_BUF / 1024) - 1;  // muat buffer
    mulaiSerangan(MD_OVERSIZE, (a1 > 0) ? a1 : 60, 0, kb,
                  0, ATK_S2_BURST_DEF, "S3 payload abnormal / oversized");
  } else {
    Serial.println("[CMD] tidak dikenal. Yang valid: STATUS | NORMAL | "
                   "S1 [dtk] [rate] | S1N [jumlah] [rate] | S2 [dtk] [burst] | S3 [dtk] [KB] | "
                   "S4 [dtk] [rate]");
  }
}

/* Baca perintah dari Serial Monitor (non-blocking, per baris) */
void bacaSerial() {
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\n' || c == '\r') {
      if (barisSerial.length() > 0) {
        jalankanPerintah(barisSerial, "SERIAL MONITOR");
        barisSerial = "";
      }
    } else {
      barisSerial += c;
    }
  }
}

/* Callback: pesan masuk pada topik perintah (iot/cmd/suhu | iot/cmd/all) */
void saatPerintahMasuk(char* topic, byte* payload, unsigned int len) {
  String cmd;
  cmd.reserve(len);
  for (unsigned int i = 0; i < len; i++) cmd += (char)payload[i];
  jalankanPerintah(cmd, topic);
}

/* ==================== MODE NORMAL (logika v9.1) ==================== */
void loopNormal() {
  if (millis() - lastPub < INTERVAL_MS) return;
  lastPub = millis();

  // baca DHT22 dgn percobaan ulang (sensor kadang gagal sekali)
  float suhu = NAN, rh = NAN;
  for (int i = 0; i < 3 && isnan(suhu); i++) {
    suhu = dht.readTemperature();
    rh   = dht.readHumidity();
    if (isnan(suhu) || isnan(rh)) { delay(500); suhu = NAN; }
  }
  if (isnan(suhu) || isnan(rh)) {
    Serial.println("[DHT22] baca gagal 3x — dilewati (dtk berikutnya)");
    return;
  }

  String p = "{\"device\":\"ESP32-1\",\"sensor\":\"DHT22\"";
  p += ",\"suhu_c\":" + String(suhu, 1);
  p += ",\"kelembaban_pct\":" + String(rh, 1);
  p += ",\"ts\":" + String(millis() / 1000) + "}";

  bool ok = mqtt.publish(TOPIC_DATA, p.c_str());
  Serial.println("[PUBLISH] " + p + (ok ? "" : " (GAGAL)"));
  setLED(false); delay(60); setLED(true);      // kedip singkat = kirim
}

void setup() {
  Serial.begin(115200);
  pinMode(PIN_LED, OUTPUT);
  setLED(false);
  dht.begin();
  randomSeed(esp_random());                    // benih acak utk S2/S3

  sambungkanWiFi();

  mqtt.setServer(MQTT_HOST, MQTT_PORT);
  mqtt.setKeepAlive(30);
  mqtt.setSocketTimeout(5);
  mqtt.setBufferSize(ATK_BUF);                 // muat payload S3 (8 KB)
  mqtt.setCallback(saatPerintahMasuk);         // topik perintah aktif

  Serial.println();
  Serial.println("[v9.3.3-ATK] Firmware node 1 siap. Perintah serangan:");
  Serial.println("           S1 [dtk] [rate] | S1N [jumlah] [rate] | S2 [dtk] [burst] | S3 [dtk] [KB] |");
  Serial.println("           S4 [dtk] [rate] | NORMAL | STATUS");
  Serial.println("           (Serial Monitor ini, atau topik iot/cmd/*)");
  Serial.println();
}

void loop() {
  rawatKoneksi();
  bacaSerial();

  if (!mqtt.connected()) { delay(100); return; }

  switch (mode) {
    case MD_BANJIR:   loopBanjir();   break;
    case MD_BURST:    loopBurst();    break;
    case MD_OVERSIZE: loopOversize(); break;
    default:          loopNormal();   break;
  }
}
