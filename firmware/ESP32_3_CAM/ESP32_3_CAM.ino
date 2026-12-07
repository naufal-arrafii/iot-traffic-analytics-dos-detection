/* MINT Node 3: based on supplied v9.3.2 sketch. Existing normal camera,
 * connection maintenance, STATUS, STOP and pre-existing control handlers retained.
 * S3 is a fixed single-message transfer diagnostic (210 KiB), not a timed
 * oversized traffic loop. Dashboard requests are camera-specific and bounded.
 * S3 can be repeated after 60 s and a successful normal photo publish.
 * Requires Arduino-ESP32 with ESP-MQTT, PubSubClient, and PSRAM.
 * Use only on the isolated MINT lab network. Back up original before upload.
 */
// ---------------------- KONFIGURASI (EDIT INI) ----------------------
const char* WIFI_SSID  = "MINT-LAB";       // <-- GANTI: nama WiFi lab
const char* WIFI_PASS  = "mintlab2026";    // <-- GANTI: password WiFi lab

IPAddress NODE_IP  (192, 168, 7, 104);     // ESP32-3 (devices.json)
IPAddress NODE_GW  (192, 168, 7, 1);
IPAddress NODE_MASK(255, 255, 255, 0);
IPAddress NODE_DNS (192, 168, 7, 1);

const char* MQTT_HOST = "192.168.7.101";   // laptop server (broker)
const int   MQTT_PORT = 1883;

const char* TOPIC_DATA     = "iot/kamera";
const char* TOPIC_STATUS   = "iot/kamera/status";
const char* TOPIC_DIAG_STATUS = "iot/kamera/uji/status";
const char* TOPIC_CMD      = "iot/cmd/kamera";  // perintah khusus node ini
const char* TOPIC_CMD_ALL  = "iot/cmd/all";     // perintah semua node (S4)
const char* CLIENT_ID      = "mint-node3-kamera";

const uint32_t INTERVAL_MS = 10000UL;      // foto tiap 10 dtk (baseline v9)

// LED merah di belakang board CAM: aktif RENDAH
#define PIN_LED    33
#define LED_ON     LOW
#define LED_OFF    HIGH

// ------------------- konfigurasi mode serangan (v9.3.2-ATK) ---------
// Rate jauh lebih rendah dari node lain (500) -- lihat alasan brownout
// di kepala berkas. Jangan dinaikkan tanpa suplai 5V/2A + kapasitor teruji.
const uint16_t ATK_MAX_DURASI    = 300;        // detik -- batas etika uji
const uint16_t ATK_RATE_MAX      = 200;        // msg/dtk maksimum (node lain 500)
const size_t S3_TEST_BYTES = 210UL * 1024UL;
const uint32_t S3_COOLDOWN_MS = 60000UL;
// ---------------------------------------------------------------------

#include "esp_camera.h"
#include <WiFi.h>
#include <PubSubClient.h>
#include <mqtt_client.h>
#include <esp_idf_version.h>
#include <atomic>
#include <cstring>
#include <cstdlib>
#include <esp_system.h>                     // esp_random() utk benih acak

/* ---------- Pin AI-Thinker ESP32-CAM (standar) ---------- */
#define PWDN_GPIO_NUM  32
#define RESET_GPIO_NUM -1
#define XCLK_GPIO_NUM   0
#define SIOD_GPIO_NUM  26
#define SIOC_GPIO_NUM  27
#define Y9_GPIO_NUM    35
#define Y8_GPIO_NUM    34
#define Y7_GPIO_NUM    39
#define Y6_GPIO_NUM    36
#define Y5_GPIO_NUM    21
#define Y4_GPIO_NUM    19
#define Y3_GPIO_NUM    18
#define Y2_GPIO_NUM     5
#define VSYNC_GPIO_NUM 25
#define HREF_GPIO_NUM  23
#define PCLK_GPIO_NUM  22

WiFiClient net;
PubSubClient mqtt(net);

bool   camOk = false, pakaiStatis = true;
uint8_t gagalFrame = 0;
uint32_t tWiFiDown = 0, tMqttDown = 0, tCobaMqtt = 0, lastPub = 0;
size_t   mqttBufKini = 48 * 1024;           // ukuran buffer MQTT saat ini (v9.3.2-ATK)

/* ------------------------ state mode serangan (v9.3.2-ATK) --------- */
enum ModeSerangan { MD_NORMAL, MD_BANJIR, MD_BURST };
ModeSerangan mode = MD_NORMAL;

uint32_t atk_t0 = 0, atk_dur = 0, atk_lastMsg = 0;
uint16_t atk_rate = 50;
uint32_t atk_kirim = 0, atk_gagal = 0;
uint16_t atk_burstSisa = 0;      // sisa pesan pada burst S2 yang berjalan
uint32_t atk_burstBerikut = 0;   // waktu mulai burst S2 berikutnya
bool s3Done = false;
bool s3PhotoRecovered = true;
uint32_t s3Finished = 0;
String diagPending = "";
String diagLast = "";

void laporDiag(const String& id, const char* status) {
  if (id.length() != 16 || !mqtt.connected()) return;
  String msg = id + " " + status;
  mqtt.publish(TOPIC_DIAG_STATUS, msg.c_str(), false);
}

// statistik serangan terakhir (ditampilkan perintah STATUS)
uint32_t st_kirim = 0, st_gagal = 0, st_durasi = 0;
String   st_nama  = "-";

String barisSerial = "";         // akumulator perintah dari Serial Monitor

void setLED(bool nyala) { digitalWrite(PIN_LED, nyala ? LED_ON : LED_OFF); }

/* ---------- Kamera: init + re-init pemulihan ---------- */
bool initKamera() {
  camera_config_t cfg = {};
  cfg.ledc_channel = LEDC_CHANNEL_0;
  cfg.ledc_timer   = LEDC_TIMER_0;
  cfg.pin_d0 = Y2_GPIO_NUM;  cfg.pin_d1 = Y3_GPIO_NUM;
  cfg.pin_d2 = Y4_GPIO_NUM;  cfg.pin_d3 = Y5_GPIO_NUM;
  cfg.pin_d4 = Y6_GPIO_NUM;  cfg.pin_d5 = Y7_GPIO_NUM;
  cfg.pin_d6 = Y8_GPIO_NUM;  cfg.pin_d7 = Y9_GPIO_NUM;
  cfg.pin_xclk = XCLK_GPIO_NUM;
  cfg.pin_pclk = PCLK_GPIO_NUM;
  cfg.pin_vsync = VSYNC_GPIO_NUM;
  cfg.pin_href  = HREF_GPIO_NUM;
  cfg.pin_sccb_sda = SIOD_GPIO_NUM;
  cfg.pin_sccb_scl = SIOC_GPIO_NUM;
  cfg.pin_pwdn  = PWDN_GPIO_NUM;
  cfg.pin_reset = RESET_GPIO_NUM;
  cfg.xclk_freq_hz = 10000000;            // 10 MHz: lebih stabil (fix v9.1)
  cfg.pixel_format = PIXFORMAT_JPEG;
  cfg.frame_size   = FRAMESIZE_VGA;       // 640x480 -> JPEG ~8-16 KB (v9.2.6)
  cfg.jpeg_quality = 12;                  // 10-63; makin kecil makin besar
  if (psramFound()) {                     // buffer ganda di PSRAM (v9.2.6)
    cfg.fb_count    = 2;
    cfg.fb_location = CAMERA_FB_IN_PSRAM;
  } else {
    cfg.fb_count    = 1;
    cfg.fb_location = CAMERA_FB_IN_DRAM;
  }
  cfg.grab_mode    = CAMERA_GRAB_LATEST;  // selalu ambil frame termutakhir
  return esp_camera_init(&cfg) == ESP_OK;
}

/* ---------- WiFi: statis -> fallback DHCP -> auto-reconnect ---------- */
void sambungkanWiFi() {
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);                   // frame/MQTT tidak tersendat
  WiFi.setTxPower(WIFI_POWER_11dBm);      // v9.2.6: tekan puncak arus radio
                                          // (anti-brownout; jarak lab aman)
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

/* ---------- MQTT: LWT + langganan topik perintah + diagnostik rc ---------- */
bool sambungkanMQTT() {
  Serial.printf("[MQTT] menyambung ke %s:%d ... ", MQTT_HOST, MQTT_PORT);
  if (mqtt.connect(CLIENT_ID, TOPIC_STATUS, 0, true, "offline")) {
    mqtt.publish(TOPIC_STATUS, "online", true);
    mqtt.subscribe(TOPIC_CMD);                    // v9.3.2-ATK: perintah node ini
    mqtt.subscribe(TOPIC_CMD_ALL);                // v9.3.2-ATK: perintah serentak (S4)
    Serial.println("TERHUBUNG (LWT aktif, perintah aktif)");
    // v9.2.6: foto pertama menyusul ~1,5 dtk — beri waktu suplai stabil
    // setelah lonjakan arus connect WiFi+MQTT.
    lastPub = millis() - INTERVAL_MS + 1500UL;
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

/* ============== BLOK SERANGAN (v9.3.2-ATK, disesuaikan utk CAM) ===========
 * Porting dari Node 1 v9.3-ATK, DIKETATKAN khusus utk board ini: rate lebih
 * rendah (ATK_RATE_MAX), kamera berhenti total selama menyerang (lihat
 * loop()). S3 memakai client diagnostik terpisah.
 * ========================================================================= */

const char* namaMode() {
  switch (mode) {
    case MD_BANJIR:   return "SERANGAN S1/S4 (flooding)";
    case MD_BURST:    return "SERANGAN S2 (message burst)";
    default:          return "NORMAL (foto tiap 10 dtk)";
  }
}

void tampilkanStatus() {
  Serial.println("-------------------- STATUS NODE 3 (KAMERA) ------------");
  Serial.printf("Mode     : %s\n", namaMode());
  Serial.printf("WiFi     : %s (RSSI %d dBm)\n",
                WiFi.localIP().toString().c_str(), WiFi.RSSI());
  Serial.printf("MQTT     : %s | broker %s:%d | buffer %u KB\n",
                mqtt.connected() ? "TERHUBUNG" : "PUTUS",
                MQTT_HOST, MQTT_PORT, (unsigned)(mqttBufKini / 1024));
  Serial.printf("Kamera   : %s | PSRAM %s\n",
                camOk ? "siap" : "TIDAK siap (coba re-init)",
                psramFound() ? "ada" : "TIDAK ada");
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
  Serial.println("Perintah : S1 [dtk] [rate] | S2 [dtk] | S3 (uji tunggal via Serial) |");
  Serial.println("           S4 [dtk] [rate] | NORMAL | STATUS");
  Serial.println("           (rate maks 200/dtk — board ini rawan brownout;");
  Serial.println("            Serial Monitor ini / topik iot/cmd/kamera /");
  Serial.println("            iot/cmd/all)");
  Serial.printf("S3 uji   : %s | 210 KiB | Serial / diagnostik dashboard\n",
                (!s3Done || (s3PhotoRecovered && millis() - s3Finished >= S3_COOLDOWN_MS)) ? "siap" : "tunggu pemulihan/jeda");
  Serial.println("--------------------------------------------------------");
}

/* Satu transfer diagnostik, memakai client sementara agar client normal
   tetap memiliki LWT dan langganan kontrol seperti firmware asal. */
struct S3Context {
  std::atomic<bool> connected{false};
  std::atomic<bool> failed{false};
};
void s3Event(void* arg, esp_event_base_t, int32_t id, void*) {
  S3Context* ctx = static_cast<S3Context*>(arg);
  if (id == MQTT_EVENT_CONNECTED) ctx->connected.store(true);
  else if (id == MQTT_EVENT_DISCONNECTED || id == MQTT_EVENT_ERROR) {
    ctx->connected.store(false);
    ctx->failed.store(true);
  }
}
void ujiPayloadS3(const String& requestId) {
  if (mode != MD_NORMAL || !camOk || !psramFound() || !mqtt.connected() ||
      WiFi.status() != WL_CONNECTED || WiFi.localIP() != NODE_IP) {
    Serial.println("[S3] Ditolak: kamera, PSRAM, koneksi atau mode normal belum siap.");
    laporDiag(requestId, "rejected_not_ready");
    return;
  }
  if (s3Done && (!s3PhotoRecovered || millis() - s3Finished < S3_COOLDOWN_MS)) {
    Serial.println("[S3] Tunggu foto normal dan jeda 60 detik; tidak perlu reset.");
    laporDiag(requestId, "rejected_cooldown");
    return;
  }
  char* payload = static_cast<char*>(ps_malloc(S3_TEST_BYTES));
  if (!payload) { Serial.println("[S3] Alokasi PSRAM gagal."); laporDiag(requestId, "failed_memory"); return; }
  laporDiag(requestId, "accepted");
  const char prefix[] = "{\"device\":\"ESP32-3\",\"atk\":1,\"test\":\"single_transfer\",\"data\":\"";
  const char suffix[] = "\"}";
  memset(payload, 'A', S3_TEST_BYTES);
  memcpy(payload, prefix, sizeof(prefix) - 1);
  memcpy(payload + S3_TEST_BYTES - (sizeof(suffix) - 1), suffix, sizeof(suffix) - 1);
  S3Context ctx;
  esp_mqtt_client_config_t cfg = {};
#if ESP_IDF_VERSION_MAJOR >= 5
  cfg.broker.address.uri = "mqtt://192.168.7.101:1883";
  cfg.credentials.client_id = "mint-node3-kamera-diag";
  cfg.session.protocol_ver = MQTT_PROTOCOL_V_3_1_1;
  cfg.network.disable_auto_reconnect = true;
  cfg.network.timeout_ms = 4000;
#else
  cfg.uri = "mqtt://192.168.7.101:1883";
  cfg.client_id = "mint-node3-kamera-diag";
  cfg.protocol_ver = MQTT_PROTOCOL_V_3_1_1;
  cfg.disable_auto_reconnect = true;
  cfg.network_timeout_ms = 4000;
#endif
  esp_mqtt_client_handle_t diag = esp_mqtt_client_init(&cfg);
  bool started = false;
  int result = -1;
  uint32_t begin = millis();
  if (diag && esp_mqtt_client_register_event(diag, MQTT_EVENT_ANY, s3Event, &ctx) == ESP_OK &&
      esp_mqtt_client_start(diag) == ESP_OK) {
    started = true;
    while (!ctx.connected.load() && !ctx.failed.load() && millis() - begin < 5000UL) delay(20);
    if (ctx.connected.load()) {
      Serial.printf("[S3] Transfer tunggal %u byte\n", (unsigned)S3_TEST_BYTES);
      result = esp_mqtt_client_publish(diag, TOPIC_DATA, payload, (int)S3_TEST_BYTES, 0, 0);
    }
  }
  if (diag) {
    if (started) esp_mqtt_client_stop(diag);
    esp_mqtt_client_destroy(diag);
  }
  free(payload);
  s3Done = true;
  s3PhotoRecovered = false;
  s3Finished = millis();
  st_nama = "S3 uji transfer tunggal";
  st_kirim = result >= 0 ? 1 : 0;
  st_gagal = result >= 0 ? 0 : 1;
  st_durasi = (millis() - begin) / 1000UL;
  lastPub = millis() - INTERVAL_MS + 300UL;
  Serial.printf("[S3] API=%d; cek PCAP untuk bukti pesan utuh. Foto normal dilanjutkan.\n", result);
  laporDiag(requestId, result >= 0 ? "api_ok" : "failed_transfer");
}

void mulaiSerangan(ModeSerangan m, uint16_t dtk, uint16_t rate, uint16_t kb,
                   const char* nama) {
  if (!mqtt.connected()) {
    Serial.println("[ATK] DITOLAK — MQTT belum tersambung, perintah diabaikan");
    return;
  }
  if (dtk < 1)              dtk = 1;
  if (dtk > ATK_MAX_DURASI) dtk = ATK_MAX_DURASI;   // pengaman etika
  if (rate < 1)             rate = 1;
  if (rate > ATK_RATE_MAX)  rate = ATK_RATE_MAX;    // v9.3.2: 200, bukan 500

  mode        = m;
  atk_t0      = millis();
  atk_dur     = (uint32_t)dtk * 1000UL;
  atk_rate    = rate;
  atk_kirim   = 0;
  atk_gagal   = 0;
  atk_lastMsg = 0;
  atk_burstSisa    = (m == MD_BURST) ? 50 : 0;  // burst pertama langsung
  atk_burstBerikut = 0;

  Serial.println();
  Serial.println("[ATK] ==================================================");
  Serial.printf("[ATK]  MULAI %s — %u dtk", nama, (unsigned)dtk);
  if (m == MD_BANJIR)   Serial.printf(" @ %u msg/dtk", (unsigned)rate);
  Serial.println();
  Serial.println("[ATK]  HANYA utk jaringan lab terisolasi MINT (etika uji)");
  Serial.println("[ATK]  Kamera DIHENTIKAN sementara (fokus daya ke radio).");
  Serial.println("[ATK]  Board ini rawan brownout — pastikan suplai 5V>=2A +");
  Serial.println("[ATK]  kapasitor 470-1000 uF bila serangan berlangsung lama.");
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
            : "-";
  Serial.printf("\n[ATK SELESAI] %lu pesan terkirim, %lu gagal, %lu dtk "
                "-> efektif %.1f msg/dtk\n",
                (unsigned long)atk_kirim, (unsigned long)atk_gagal,
                (unsigned long)durasi, atk_kirim / (float)durasi);
  Serial.println("[ATK] Node kembali NORMAL — foto dilanjutkan. Cek dashboard "
                 "PPS/Anomali dan notifikasi Telegram.\n");
  mode = MD_NORMAL;
  gagalFrame  = 0;                        // mulai bersih saat kamera jalan lagi
  lastPub = millis() - INTERVAL_MS + 300UL;   // foto normal menyusul sebentar lagi
}

/* Satu pesan serangan kecil (S1/S2/S4): marker ringan + penanda "atk":1.
   TIDAK mengambil foto -- kamera sengaja berhenti selama serangan (lihat
   loop()) supaya beban daya terfokus ke radio WiFi, bukan OV2640. */
void kirimPesanSerangan() {
  char buf[96];
  snprintf(buf, sizeof(buf),
           "{\"device\":\"ESP32-3\",\"sensor\":\"ESP32-CAM\","
           "\"frame\":\"flood\",\"seq\":%lu,\"atk\":1}",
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
  if (kini - atk_t0 >= atk_dur) { selesaiSerangan(); return; }
  uint32_t jeda = 1000UL / atk_rate;
  if (jeda == 0) jeda = 1;
  if (kini - atk_lastMsg >= jeda) {
    atk_lastMsg = kini;
    kirimPesanSerangan();
  }
}

/* S2 : 50 pesan kilat lalu jeda acak 5-15 dtk, berulang s.d. durasi habis */
void loopBurst() {
  uint32_t kini = millis();
  if (kini - atk_t0 >= atk_dur) { selesaiSerangan(); return; }
  if (atk_burstSisa > 0) {
    kirimPesanSerangan();
    if (--atk_burstSisa == 0)
      atk_burstBerikut = kini + random(5000, 15000);
    delay(2);                            // ledakkan 50 pesan secepatnya
  } else if (atk_burstBerikut != 0 && kini >= atk_burstBerikut) {
    atk_burstSisa    = 50;
    atk_burstBerikut = 0;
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
    mulaiSerangan(MD_BANJIR, (a1 > 0) ? a1 : 60, (a2 > 0) ? a2 : 50,
                  0, "S1 high-frequency publish (flooding)");
  } else if (kode == "S4") {
    mulaiSerangan(MD_BANJIR, (a1 > 0) ? a1 : 10, (a2 > 0) ? a2 : 30,
                  0, "S4 flooding topik node ini");
  } else if (kode == "S2") {
    mulaiSerangan(MD_BURST, (a1 > 0) ? a1 : 90, 0, 0,
                  "S2 message burst (50 pesan, jeda acak 5-15 dtk)");
  } else if (kode == "S3") {
    if (strcmp(sumber, "SERIAL MONITOR") != 0 || cmd != "S3") {
      Serial.println("[S3] Uji transfer tunggal: ketik S3 di Serial Monitor (tanpa parameter).");
    } else {
      ujiPayloadS3("");
    }
  } else {
    Serial.println("[CMD] tidak dikenal. Yang valid: STATUS | NORMAL | "
                   "S1 [dtk] [rate] | S2 [dtk] | S3 (uji tunggal via Serial) | "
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

/* Callback: pesan masuk pada topik perintah (iot/cmd/kamera | iot/cmd/all) */
void saatPerintahMasuk(char* topic, byte* payload, unsigned int len) {
  String cmd;
  cmd.reserve(len);
  for (unsigned int i = 0; i < len; i++) cmd += (char)payload[i];
  // Only a fixed camera-specific diagnostic; never interpret size/rate/duration here.
  if (cmd.startsWith("DIAG_S3 ")) {
    if (strcmp(topic, TOPIC_CMD) != 0 || cmd.length() != 24) return;
    String id = cmd.substring(8);
    for (unsigned int i=0; i<id.length(); ++i) {
      char c=id[i];
      if (!((c>='0' && c<='9') || (c>='a' && c<='f'))) return;
    }
    if (id == diagLast || id == diagPending) return;
    if (diagPending.length()) { laporDiag(id, "rejected_busy"); return; }
    diagPending = id;
    return;
  }
  jalankanPerintah(cmd, topic);
}

/* ==================== MODE NORMAL (logika v9.2.6, tidak diubah) ==================== */
void loopNormal() {
  if (millis() - lastPub < INTERVAL_MS) return;
  lastPub = millis();

  if (!camOk) {                       // coba pulihkan kamera tiap interval
    camOk = initKamera();
    if (!camOk) { Serial.println("[CAM] re-init masih gagal"); return; }
    Serial.println("[CAM] kamera pulih lewat re-init");
  }

  camera_fb_t *fb = esp_camera_fb_get();
  if (!fb) {
    Serial.println("[CAM] ambil frame gagal");
    if (++gagalFrame >= 5) {          // pemulihan total kamera (v9.1)
      Serial.println("[CAM] 5x gagal — deinit + init ulang...");
      esp_camera_deinit();
      camOk = initKamera();
      gagalFrame = 0;
    }
    return;
  }
  gagalFrame = 0;

  bool ok = mqtt.publish(TOPIC_DATA, fb->buf, fb->len);   // JPEG, QoS 0
  if (!ok) {                          // v9.2.6: ulangi sekali bila gagal
    Serial.println("[PUBLISH] gagal — coba ulang 1x...");
    delay(200);
    ok = mqtt.publish(TOPIC_DATA, fb->buf, fb->len);
  }
  Serial.printf("[PUBLISH] JPEG %u KB -> %s (%s)\n",
                fb->len / 1024, TOPIC_DATA, ok ? "ok" : "GAGAL");
  if (ok && mqtt.connected()) s3PhotoRecovered = true;
  esp_camera_fb_return(fb);
  setLED(false); delay(60); setLED(true);
}

void setup() {
  Serial.begin(115200);
  pinMode(PIN_LED, OUTPUT);
  setLED(false);
  randomSeed(esp_random());             // v9.3.2-ATK: benih acak utk S2/S3

  // v9.2.6: banner versi — verifikasi firmware baru sudah terpasang
  Serial.println();
  Serial.println("=== MINT Node 3 KAMERA — v9.3.2 basis + S3 uji tunggal ===");
  Serial.printf("[PWR] PSRAM: %s\n", psramFound()
                ? "ada (buffer ganda fb_count=2, S3 uji tunggal tersedia)"
                : "TIDAK ada (fb_count=1, S3 uji tunggal tidak tersedia)");
  Serial.println("[PWR] suplai wajib 5V >= 2A + kapasitor 470-1000 uF");

  camOk = initKamera();                 // gagal kamera TIDAK fatal (v9.1)
  Serial.println(camOk ? "[CAM] kamera siap (VGA, grab-latest)"
                       : "[CAM] init gagal — node tetap online, "
                         "akan coba re-init otomatis");

  delay(800);                           // v9.2.6: jeda — suplai stabil
                                        // sebelum radio WiFi menarik arus
  sambungkanWiFi();

  mqttBufKini = 48 * 1024;
  mqtt.setBufferSize((uint16_t)mqttBufKini);   // muat JPEG + overhead MQTT
  mqtt.setServer(MQTT_HOST, MQTT_PORT);
  mqtt.setKeepAlive(30);
  mqtt.setSocketTimeout(4);             // v9.2.6: 4 dtk
  mqtt.setCallback(saatPerintahMasuk);  // v9.3.2-ATK: topik perintah aktif

  Serial.println();
  Serial.println("[v9.3.2-ATK] Firmware node 3 siap. Perintah serangan:");
  Serial.println("           S1 [dtk] [rate] | S2 [dtk] | S3 (uji tunggal via Serial) |");
  Serial.println("           S4 [dtk] [rate] | NORMAL | STATUS");
  Serial.println("           rate maks 200/dtk (board ini rawan brownout)");
  Serial.println("           (Serial Monitor ini, atau topik iot/cmd/kamera");
  Serial.println("            / iot/cmd/all)");
  Serial.println();
}

void loop() {
  rawatKoneksi();
  bacaSerial();                         // v9.3.2-ATK: perintah dari Serial

  if (!mqtt.connected()) { diagPending = ""; delay(100); return; }

  // Run once outside the MQTT callback. Existing S3 checks are unchanged.
  if (diagPending.length()) {
    String id = diagPending;
    diagPending = "";
    diagLast = id;
    ujiPayloadS3(id);
    return;
  }

  switch (mode) {                       // v9.3.2-ATK: kamera berhenti total
    case MD_BANJIR:   loopBanjir();   break;   // selama mode serangan apa pun
    case MD_BURST:    loopBurst();    break;
    default:          loopNormal();   break;
  }
}
