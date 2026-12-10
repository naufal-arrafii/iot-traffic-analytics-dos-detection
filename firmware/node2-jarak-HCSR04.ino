/*
 * ================================================================
 *  MINT — Node 2 : JARAK (ESP32 DevKit V1 + HC-SR04) [FIRMWARE v9.3.3-ATK]
 * ----------------------------------------------------------------
 *  Topik data   : iot/jarak  -> {"device":"ESP32-2","sensor":"HC-SR04",
 *                                "jarak_cm":45.2,"event":"heartbeat","ts":123}
 *  Topik status : iot/jarak/status -> "online" (retain) / "offline" (LWT)
 *  IP statis    : 192.168.7.103  (registry devices.json v9)
 *  Broker       : 192.168.7.101 : 1883 (laptop server, Mosquitto)
 *
 *  v9.3.3-ATK — MODE SERANGAN DARI NODE (porting dari Node 1 v9.3.3-ATK):
 *   - Skenario S1/S2/S3 (dan S4 per-node) bisa dijalankan LANGSUNG dari
 *     perangkat ini — melengkapi jobdesk Tabel 3.2 proposal & deliverable (b).
 *   - Pemicu: Serial Monitor 115200 (line ending = Newline) ATAU topik
 *     perintah MQTT  iot/cmd/jarak  (node ini)  dan  iot/cmd/all  (semua).
 *   - Pengaman: durasi maks 600 dtk, rate maks 1000/dtk, S2 burst maks 2.000/gelombang, S1N maks 500.000 pesan (v9.3.3); perintah ditolak saat MQTT putus,
 *     payload serangan bertanda "atk":1 (filter Wireshark mqtt contains "atk":1).
 *   - Sintaks v9.3.3: S1 [dtk] [rate] | S1N [jumlah] [rate] (mode jumlah
 *     paket) | S2 [dtk] [burst] | S3 [dtk] [KB] | S4 [dtk] [rate] | STATUS.
 *   - Parameter default sama persis scripts/attack_sim.py (threshold tidak berubah).
 *
 *  Perilaku publish NORMAL (sesuai proposal, smart door lock):
 *   - EVENT: kirim saat jarak < 50 cm ("pintu_buka") atau berubah >10 cm
 *   - HEARTBEAT: tiap 10 dtk walau tidak ada kejadian (baseline v9,
 *     selaras devices.json interval_s=10 dan kalibrasi threshold)
 *
 *  PERBAIKAN v9.1 (dipertahankan):
 *   1. IP statis .103 SESUAI devices.json (firmware lama memakai IP
 *      lain -> ping dashboard gagal -> node tampak OFFLINE).
 *   2. Heartbeat TETAP dikirim walau sensor gagal baca (jarak_cm=-1,
 *      event "sensor_error") supaya status node jelas di dashboard.
 *   3. Fallback DHCP bila IP statis gagal + WiFi.setSleep(false).
 *   4. Self-healing: WiFi >60 dtk -> reconnect; MQTT >5 menit -> restart.
 *   5. Interval/event = baseline kalibrasi threshold v9.
 *
 *  Wiring HC-SR04:
 *    VCC  -> VIN (5V)   <-- HC-SR04 butuh 5V agar ukurannya stabil
 *    GND  -> GND
 *    TRIG -> GPIO 5
 *    ECHO -> GPIO 18    <-- WAJIB via pembagi tegangan 1k + 2k (5V->3.3V)!
 *
 *  Library: PubSubClient (Nick O'Leary). Sensor dibaca manual (pulseIn).
 *  Board: "ESP32 Dev Module" | Upload 921600 | Serial Monitor 115200
 * ================================================================
 */

// ---------------------- KONFIGURASI (EDIT INI) ----------------------
const char* WIFI_SSID  = "MINT-LAB";       // <-- GANTI: nama WiFi lab
const char* WIFI_PASS  = "mintlab2026";    // <-- GANTI: password WiFi lab

IPAddress NODE_IP  (192, 168, 7, 103);     // ESP32-2 (devices.json)
IPAddress NODE_GW  (192, 168, 7, 1);
IPAddress NODE_MASK(255, 255, 255, 0);
IPAddress NODE_DNS (192, 168, 7, 1);

const char* MQTT_HOST = "192.168.7.101";   // laptop server (broker)
const int   MQTT_PORT = 1883;

const char* TOPIC_DATA     = "iot/jarak";
const char* TOPIC_STATUS   = "iot/jarak/status";
const char* TOPIC_CMD      = "iot/cmd/jarak";   // perintah khusus node ini
const char* TOPIC_CMD_ALL  = "iot/cmd/all";     // perintah semua node (S4)
const char* CLIENT_ID      = "mint-node2-jarak";

const uint32_t HEARTBEAT_MS = 10000UL;     // heartbeat 10 dtk (baseline v9)
const float    AMBANG_PINTU = 50.0;        // cm — di bawah ini "pintu_buka"
const float    DELTA_GERAK  = 10.0;        // cm — perubahan berarti
const uint32_t MIN_EVENT_MS = 1000UL;      // jeda minimal antar event

const uint8_t PIN_TRIG = 5;
const uint8_t PIN_ECHO = 18;               // lewat pembagi tegangan!
const uint8_t PIN_LED  = 2;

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
#include <esp_system.h>                     // esp_random() utk benih acak

WiFiClient net;
PubSubClient mqtt(net);

bool   pakaiStatis = true;
float  jarakTerakhir = -1.0;
uint32_t tWiFiDown = 0, tMqttDown = 0, tCobaMqtt = 0, tEvent = 0, tBeat = 0;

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

float bacaJarakCm() {
  digitalWrite(PIN_TRIG, LOW);  delayMicroseconds(3);
  digitalWrite(PIN_TRIG, HIGH); delayMicroseconds(10);
  digitalWrite(PIN_TRIG, LOW);
  long d = pulseIn(PIN_ECHO, HIGH, 30000);   // timeout 30 ms
  if (d == 0) return NAN;                    // tidak ada pantulan
  return d * 0.0343 / 2.0;                   // kecepatan suara
}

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
    WiFi.disconnect(true, true);
    delay(300);
    sambungkanWiFi();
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
    tBeat = millis() - HEARTBEAT_MS;              // heartbeat pertama SEGERA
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

/* ---------- Perawatan koneksi ---------- */
void rawatKoneksi() {
  uint32_t kini = millis();

  if (WiFi.status() != WL_CONNECTED) {
    setLED(false);
    if (tWiFiDown == 0) tWiFiDown = kini;
    if (kini - tWiFiDown > 60000UL) {
      Serial.println("[WiFi] terputus >60 dtk — menyambung ulang...");
      tWiFiDown = 0;
      sambungkanWiFi();
    }
    return;
  }
  tWiFiDown = 0;

  if (!mqtt.connected()) {
    setLED(false);
    if (tMqttDown == 0) tMqttDown = kini;
    if (kini - tMqttDown > 300000UL) {
      Serial.println("[MQTT] mati >5 menit — me-restart ESP32...");
      ESP.restart();
    }
    if (kini - tCobaMqtt >= 3000UL) {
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
 * Porting dari Node 1 v9.3.3-ATK; parameter & pengaman identik.        */

const char* namaMode() {
  switch (mode) {
    case MD_BANJIR:   return "SERANGAN S1/S4 (flooding)";
    case MD_BURST:    return "SERANGAN S2 (message burst)";
    case MD_OVERSIZE: return "SERANGAN S3 (payload oversized)";
    default:          return "NORMAL (event + heartbeat 10 dtk)";
  }
}

void tampilkanStatus() {
  Serial.println("-------------------- STATUS NODE 2 --------------------");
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
  Serial.println("           (Serial Monitor ini / topik iot/cmd/jarak /");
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
  tBeat = millis() - HEARTBEAT_MS;        // heartbeat normal SEGERA
}

/* Satu pesan serangan kecil (S1/S2/S4): nilai acak + penanda "atk":1 */
void kirimPesanSerangan() {
  char buf[128];
  int jarakX10 = random(20, 4000);        // 2.0 - 400.0 cm (palsu)
  snprintf(buf, sizeof(buf),
           "{\"device\":\"ESP32-2\",\"sensor\":\"HC-SR04\","
           "\"jarak_cm\":%d.%d,\"event\":\"atk\","
           "\"seq\":%lu,\"atk\":1}",
           jarakX10 / 10, jarakX10 % 10,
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

/* Callback: pesan masuk pada topik perintah (iot/cmd/jarak | iot/cmd/all) */
void saatPerintahMasuk(char* topic, byte* payload, unsigned int len) {
  String cmd;
  cmd.reserve(len);
  for (unsigned int i = 0; i < len; i++) cmd += (char)payload[i];
  jalankanPerintah(cmd, topic);
}

/* ==================== MODE NORMAL (logika v9.1) ==================== */
void kirimEvent(const char* jenis, float jarak) {
  String p = "{\"device\":\"ESP32-2\",\"sensor\":\"HC-SR04\"";
  p += ",\"jarak_cm\":" + String(jarak, 1);
  p += ",\"event\":\"" + String(jenis) + "\"";
  p += ",\"ts\":" + String(millis() / 1000) + "}";
  bool ok = mqtt.publish(TOPIC_DATA, p.c_str());
  Serial.println("[PUBLISH:" + String(jenis) + "] " + p + (ok ? "" : " (GAGAL)"));
  setLED(false); delay(60); setLED(true);
}

void loopNormal() {
  uint32_t kini = millis();
  float jarak = bacaJarakCm();

  bool adaGerakan = (!isnan(jarak) && jarakTerakhir > 0 &&
                     fabs(jarak - jarakTerakhir) > DELTA_GERAK);
  bool pintuBuka  = (!isnan(jarak) && jarak < AMBANG_PINTU);

  /* EVENT: kirim saat pintu terdeteksi / jarak berubah signifikan */
  if ((!isnan(jarak)) && (pintuBuka || adaGerakan) &&
      (kini - tEvent) > MIN_EVENT_MS) {
    tEvent = kini;
    kirimEvent(pintuBuka ? "pintu_buka" : "gerakan", jarak);
  }

  /* HEARTBEAT tiap 10 dtk — TETAP jalan walau sensor gagal (fix v9.1):
   * jarak -1 + event "sensor_error" => dashboard tahu node hidup tapi
   * sensornya bermasalah, bukan node yang mati. */
  if (kini - tBeat >= HEARTBEAT_MS) {
    tBeat = kini;
    if (!isnan(jarak)) kirimEvent("heartbeat", jarak);
    else               kirimEvent("sensor_error", -1.0);
  }

  if (!isnan(jarak)) jarakTerakhir = jarak;
  delay(120);
}

void setup() {
  Serial.begin(115200);
  pinMode(PIN_TRIG, OUTPUT);
  pinMode(PIN_ECHO, INPUT);
  pinMode(PIN_LED, OUTPUT);
  setLED(false);
  randomSeed(esp_random());                    // benih acak utk S2/S3

  sambungkanWiFi();

  mqtt.setServer(MQTT_HOST, MQTT_PORT);
  mqtt.setKeepAlive(30);
  mqtt.setSocketTimeout(5);
  mqtt.setBufferSize(ATK_BUF);                 // muat payload S3 (8 KB)
  mqtt.setCallback(saatPerintahMasuk);         // topik perintah aktif

  Serial.println();
  Serial.println("[v9.3.3-ATK] Firmware node 2 siap. Perintah serangan:");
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
