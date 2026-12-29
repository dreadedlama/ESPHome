#pragma once

#include "esphome.h"
#include "esphome/components/ble_client/ble_client.h"
#include "esphome/components/esp32_ble_tracker/esp32_ble_tracker.h"
#include <aes/esp_aes.h>
#include <vector>
#include <string>
#include <array>
#include <algorithm>
#include <cstring>
#include <ctime>
#include <cinttypes>
#include <cstdlib>

static const char *TAG = "atomberg_lock";
inline bool global_in_active_mode = false;

static const esp32_ble_tracker::ESPBTUUID SERVICE_UUID =
    esp32_ble_tracker::ESPBTUUID::from_raw("0000fff0-0000-1000-8000-00805f9b34fb");
static const esp32_ble_tracker::ESPBTUUID WRITE_CHAR_UUID =
    esp32_ble_tracker::ESPBTUUID::from_raw("0000fff1-0000-1000-8000-00805f9b34fb");
static const esp32_ble_tracker::ESPBTUUID NOTIFY_CHAR_UUID =
    esp32_ble_tracker::ESPBTUUID::from_raw("0000fff2-0000-1000-8000-00805f9b34fb");

struct AtombergParsedEvent {
  std::string event_name{""};
  std::string cred_type_name{""};
  std::string pin_str{""};
  uint16_t slot_id{0};
  uint32_t ts{0};
  uint8_t battery{0};
  bool valid{false};
};

class AtombergLockComponent : public esphome::Component, public esphome::ble_client::BLEClientNode {
 public:
  text_sensor::TextSensor *last_event_sensor{nullptr};
  text_sensor::TextSensor *cred_type_sensor{nullptr};
  text_sensor::TextSensor *slot_id_sensor{nullptr};
  text_sensor::TextSensor *pin_code_sensor{nullptr};
  text_sensor::TextSensor *last_time_sensor{nullptr};
  sensor::Sensor *epoch_time_sensor{nullptr};
  sensor::Sensor *battery_sensor{nullptr};
  binary_sensor::BinarySensor *connected_sensor{nullptr};

  void set_credentials(const std::string &master_key, const std::string &lock_salt) {
    this->master_key_str_ = master_key;
    this->lock_salt_str_ = lock_salt;
    init_salt_cache();
  }

  void register_component_now() {
    struct AppAccess : public esphome::Application {
      static void add(esphome::Component *c) {
        static_cast<AppAccess &>(esphome::App).register_component_(c);
      }
    };
    AppAccess::add(this);
  }

  void init(esphome::ble_client::BLEClient *ble_client) {
    this->set_ble_client_parent(ble_client);
    ble_client->register_ble_node(this);
    if (this->parsed_salt_cache_.empty() && !this->lock_salt_str_.empty()) {
      init_salt_cache();
    }
  }

  void gattc_event_handler(esp_gattc_cb_event_t event, esp_gatt_if_t gattc_if,
                           esp_ble_gattc_cb_param_t *param) override {
    switch (event) {
      case ESP_GATTC_OPEN_EVT:
        if (param->open.status == ESP_GATT_OK) {
          ESP_LOGI(TAG, "Connected to Atomberg Lock GATT server");
          if (this->connected_sensor != nullptr) this->connected_sensor->publish_state(true);
        }
        break;

      case ESP_GATTC_DISCONNECT_EVT:
        ESP_LOGI(TAG, "Disconnected from Atomberg Lock. Resuming advertising tracker...");
        this->handshake_done_ = false;
        this->session_initialized_ = false;
        this->write_char_handle_ = 0;
        this->rx_raw_packet_.clear();
        this->expected_total_len_ = 0;
        this->pending_event_.valid = false;
        this->cancel_timeout("debounce_event_commit");
        std::memset(this->session_token_, 0, sizeof(this->session_token_));
        std::memset(this->session_key_, 0, sizeof(this->session_key_));

        global_in_active_mode = false;
        this->parent()->set_enabled(false);

        if (this->connected_sensor != nullptr) this->connected_sensor->publish_state(false);
        break;

      case ESP_GATTC_SEARCH_CMPL_EVT: {
        auto *write_chr = this->parent()->get_characteristic(SERVICE_UUID, WRITE_CHAR_UUID);
        auto *notify_chr = this->parent()->get_characteristic(SERVICE_UUID, NOTIFY_CHAR_UUID);

        if (write_chr != nullptr && notify_chr != nullptr) {
          this->write_char_handle_ = write_chr->handle;

          esp_ble_gattc_register_for_notify(
              gattc_if, this->parent()->get_remote_bda(), notify_chr->handle);

          auto *descr = this->parent()->get_config_descriptor(notify_chr->handle);
          if (descr != nullptr) {
            uint16_t notify_en = 0x0001;
            esp_ble_gattc_write_char_descr(
                gattc_if, this->parent()->get_conn_id(), descr->handle,
                sizeof(notify_en), (uint8_t *)&notify_en,
                ESP_GATT_WRITE_TYPE_RSP, ESP_GATT_AUTH_REQ_NONE);
          }

          this->set_timeout(80, [this]() { this->start_handshake(); });
        } else {
          ESP_LOGE(TAG, "Failed to locate FFF1 / FFF2 characteristics on service FFF0");
        }
        break;
      }

      case ESP_GATTC_NOTIFY_EVT:
        if (param->notify.handle != 0) {
          this->handle_raw_notification(param->notify.value, param->notify.value_len);
        }
        break;

      default:
        break;
    }
  }

 private:
  uint16_t write_char_handle_{0};
  uint8_t session_token_[4]{0};
  uint8_t session_key_[16]{0};
  bool session_initialized_{false};
  bool handshake_done_{false};

  AtombergParsedEvent pending_event_;

  std::vector<uint8_t> rx_raw_packet_;
  size_t expected_total_len_{0};
  std::string master_key_str_;
  std::string lock_salt_str_;
  std::vector<uint8_t> parsed_salt_cache_;

  void init_salt_cache() {
    parsed_salt_cache_.clear();
    parsed_salt_cache_.reserve(this->lock_salt_str_.length() / 2);
    for (size_t i = 0; i + 1 < this->lock_salt_str_.length(); i += 2) {
      uint8_t b = static_cast<uint8_t>(std::strtoul(this->lock_salt_str_.substr(i, 2).c_str(), nullptr, 16));
      parsed_salt_cache_.push_back(b);
    }
  }

  const uint8_t *get_master_key_bytes() const {
    return reinterpret_cast<const uint8_t *>(this->master_key_str_.data());
  }

  uint16_t crc16_modbus(const uint8_t *data, size_t len) {
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < len; i++) {
      crc ^= data[i];
      for (int b = 0; b < 8; b++) {
        if (crc & 0x0001) crc = (crc >> 1) ^ 0xA001;
        else crc >>= 1;
      }
    }
    return crc;
  }

  std::vector<uint8_t> encrypt_ecb(const uint8_t *key, const std::vector<uint8_t> &data) {
    esp_aes_context aes;
    esp_aes_init(&aes);
    esp_aes_setkey(&aes, key, 128);

    size_t pad_len = 16 - (data.size() % 16);
    size_t padded_size = data.size() + pad_len;

    std::vector<uint8_t> encrypted(padded_size);
    std::vector<uint8_t> block(16);

    for (size_t i = 0; i < padded_size; i += 16) {
      for (size_t j = 0; j < 16; j++) {
        size_t idx = i + j;
        if (idx < data.size()) {
          block[j] = data[idx];
        } else {
          block[j] = static_cast<uint8_t>(pad_len);
        }
      }
      esp_aes_crypt_ecb(&aes, ESP_AES_ENCRYPT, block.data(), encrypted.data() + i);
    }
    esp_aes_free(&aes);
    return encrypted;
  }

  std::vector<uint8_t> decrypt_ecb(const uint8_t *key, const uint8_t *data, size_t len) {
    if (len == 0 || len % 16 != 0) return {};
    esp_aes_context aes;
    esp_aes_init(&aes);
    esp_aes_setkey(&aes, key, 128);

    std::vector<uint8_t> decrypted(len);
    for (size_t i = 0; i < len; i += 16) {
      esp_aes_crypt_ecb(&aes, ESP_AES_DECRYPT, data + i, decrypted.data() + i);
    }
    esp_aes_free(&aes);

    if (!decrypted.empty()) {
      uint8_t pad_val = decrypted.back();
      if (pad_val > 0 && pad_val <= 16) {
        bool valid = true;
        for (size_t i = 0; i < pad_val; i++) {
          if (decrypted[decrypted.size() - 1 - i] != pad_val) {
            valid = false;
            break;
          }
        }
        if (valid) decrypted.resize(decrypted.size() - pad_val);
      }
    }
    return decrypted;
  }

  std::vector<uint8_t> decrypt_ecb(const uint8_t *key, const std::vector<uint8_t> &data) {
    return decrypt_ecb(key, data.data(), data.size());
  }

  void send_command(const std::vector<uint8_t> &payload, const uint8_t *key, uint16_t frame_seq = 3) {
    auto encrypted = encrypt_ecb(key, payload);
    uint16_t total_len = 7 + encrypted.size() + 2;

    std::vector<uint8_t> packet;
    packet.reserve(total_len);
    packet.push_back('H'); packet.push_back('S'); packet.push_back('J');
    packet.push_back(total_len >> 8);
    packet.push_back(total_len & 0xFF);
    packet.push_back(frame_seq >> 8);
    packet.push_back(frame_seq & 0xFF);
    packet.insert(packet.end(), encrypted.begin(), encrypted.end());

    uint16_t crc = crc16_modbus(packet.data(), packet.size());
    packet.push_back(crc >> 8);
    packet.push_back(crc & 0xFF);

    for (size_t i = 0; i < packet.size(); i += 20) {
      size_t chunk_len = std::min((size_t)20, packet.size() - i);
      esp_ble_gattc_write_char(
          this->parent()->get_gattc_if(), this->parent()->get_conn_id(),
          this->write_char_handle_, chunk_len, packet.data() + i,
          ESP_GATT_WRITE_TYPE_NO_RSP, ESP_GATT_AUTH_REQ_NONE);
      if (i + 20 < packet.size()) {
        vTaskDelay(pdMS_TO_TICKS(10));
      }
    }
  }

  void start_handshake() {
    ESP_LOGI(TAG, "[*] Step 1: Sending Handshake Probe (0x00F0)...");
    this->session_initialized_ = false;
    this->handshake_done_ = false;
    std::memset(this->session_token_, 0, sizeof(this->session_token_));
    std::memset(this->session_key_, 0, sizeof(this->session_key_));

    static const std::vector<uint8_t> probe = {
      0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c
    };
    send_command(probe, this->get_master_key_bytes(), 2);
  }

  void handle_raw_notification(const uint8_t *data, size_t len) {
    if (len >= 5 && data[0] == 'H' && data[1] == 'S' && data[2] == 'J') {
      this->expected_total_len_ = (data[3] << 8) | data[4];
      this->rx_raw_packet_.clear();
      this->rx_raw_packet_.reserve(this->expected_total_len_);
      this->rx_raw_packet_.assign(data, data + len);
    } else {
      this->rx_raw_packet_.insert(this->rx_raw_packet_.end(), data, data + len);
    }

    if (this->expected_total_len_ > 0 && this->rx_raw_packet_.size() >= this->expected_total_len_) {
      if (this->expected_total_len_ < 9) {
        this->rx_raw_packet_.clear();
        this->expected_total_len_ = 0;
        return;
      }

      size_t packet_size = this->expected_total_len_;
      uint16_t expected_crc = (this->rx_raw_packet_[packet_size - 2] << 8) | this->rx_raw_packet_[packet_size - 1];
      uint16_t computed_crc = crc16_modbus(this->rx_raw_packet_.data(), packet_size - 2);

      if (computed_crc != expected_crc) {
        ESP_LOGW(TAG, "CRC Mismatch: Expected 0x%04X, Computed 0x%04X", expected_crc, computed_crc);
        this->rx_raw_packet_.clear();
        this->expected_total_len_ = 0;
        return;
      }

      size_t payload_len = packet_size - 9;
      std::vector<uint8_t> payload(this->rx_raw_packet_.begin() + 7, this->rx_raw_packet_.begin() + 7 + payload_len);

      this->rx_raw_packet_.clear();
      this->expected_total_len_ = 0;

      process_packet(payload);
    }
  }

  void process_packet(const std::vector<uint8_t> &payload) {
    if (!this->session_initialized_) {
      auto dec = decrypt_ecb(this->get_master_key_bytes(), payload.data(), payload.size());
      if (dec.size() >= 4 && this->session_token_[0] == 0 && this->session_token_[1] == 0) {
        std::memcpy(this->session_token_, dec.data(), 4);
        ESP_LOGI(TAG, "[*] Step 2: Session Token acquired. Requesting Session Key...");

        std::vector<uint8_t> key_req;
        key_req.reserve(13);
        key_req.insert(key_req.end(), this->session_token_, this->session_token_ + 4);
        static const uint8_t suffix[] = {0x03, 0x00, 0xf1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c};
        key_req.insert(key_req.end(), suffix, suffix + sizeof(suffix));

        send_command(key_req, this->get_master_key_bytes(), 2);
        return;
      }
      if (dec.size() >= 29) {
        std::memcpy(this->session_key_, dec.data() + 13, 16);
        this->session_initialized_ = true;
        ESP_LOGI(TAG, "[*] Step 3: Session Key acquired. Initializing Context (0x00F2)...");

        std::vector<uint8_t> sync_cmd;
        sync_cmd.reserve(17);
        sync_cmd.insert(sync_cmd.end(), this->session_token_, this->session_token_ + 4);
        static const uint8_t prefix[] = {0x04, 0x00, 0xf2, 0x00, 0x00, 0x03, 0xe9, 0x00, 0x0c};
        sync_cmd.insert(sync_cmd.end(), prefix, prefix + sizeof(prefix));
        sync_cmd.insert(sync_cmd.end(), parsed_salt_cache_.begin(), parsed_salt_cache_.end());

        send_command(sync_cmd, this->session_key_, 3);
        return;
      }
    }

    auto dec = decrypt_ecb(this->session_key_, payload.data(), payload.size());
    if (dec.empty()) return;

    uint16_t cmd_id = 0;
    if (dec.size() >= 7) {
      cmd_id = (dec[5] << 8) | dec[6];
    }

    if (cmd_id == 0x00F2) {
      this->handshake_done_ = true;
      ESP_LOGI(TAG, "==================================================================");
      ESP_LOGI(TAG, " [+] Handshake Complete. Listening ONLY for real-time live events.");
      ESP_LOGI(TAG, "==================================================================");
      return;
    }

    if (cmd_id == 0x000A) {
      handle_live_event(dec);
    }
  }

  std::string format_ist_time(uint32_t ts) {
    if (ts < 1577836800) return "N/A";
    time_t raw_time = static_cast<time_t>(ts + 19800);
    struct tm *ti = gmtime(&raw_time);
    if (ti == nullptr) return std::to_string(ts);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%d %I:%M:%S %p", ti);
    return std::string(buf);
  }

  void handle_live_event(const std::vector<uint8_t> &dec) {
    if (dec.size() < 20) return;

    uint8_t battery = dec[13];
    uint8_t event_cat = dec[15];
    uint32_t ts = (dec[16] << 24) | (dec[17] << 16) | (dec[18] << 8) | dec[19];

    std::string event_name = "";
    std::string cred_type_name = "";
    std::string pin_str = "";
    uint16_t slot_id = 0;

    if (event_cat == 0x36) {
      event_name = "False / Denied Attempt";
      uint8_t fail_cred_type = (dec.size() > 22) ? dec[22] : 0;

      if (fail_cred_type == 0x01) {
        cred_type_name = "Unregistered Fingerprint";
      } else if (fail_cred_type == 0x02) {
        cred_type_name = "Wrong Keypad PIN";
        uint8_t pin_len = (dec.size() > 26) ? dec[26] : 0;
        if (pin_len > 0 && pin_len <= 16 && dec.size() >= (27 + pin_len)) {
          pin_str = std::string(reinterpret_cast<const char *>(dec.data() + 27), pin_len);
        }
      } else if (fail_cred_type == 0x04) {
        cred_type_name = "Unregistered NFC Card";
      } else {
        cred_type_name = "Rejected Credential";
      }
    } else if (event_cat == 0x3D) {
      event_name = "Auto-Lock / Latch";
      cred_type_name = "System Auto-Lock";
    } else if (event_cat == 0x04) {
      event_name = "Unlocked Successfully";
      uint8_t cred_type = (dec.size() > 22) ? dec[22] : 0;
      slot_id = (dec.size() > 24) ? ((dec[23] << 8) | dec[24]) : 0;

      if (cred_type == 0x01) {
        cred_type_name = "Fingerprint";
      } else if (cred_type == 0x04) {
        cred_type_name = "NFC Card";
      } else if (cred_type == 0x02) {
        cred_type_name = "PIN Code";
        uint8_t pin_len = (dec.size() > 32) ? dec[32] : 0;
        if (pin_len > 0 && pin_len <= 16 && dec.size() >= (33 + pin_len)) {
          pin_str = std::string(reinterpret_cast<const char *>(dec.data() + 33), pin_len);
        }
      } else if (cred_type == 0x00 || slot_id == 0) {
        cred_type_name = "Atomberg App";
      } else {
        cred_type_name = "Other Credential";
      }
    }

    std::string ist_str = format_ist_time(ts);
    ESP_LOGI(TAG, ">> [BUFFERED EVENT] %s | %s (Slot %u) %s%s | Time: %s",
             event_name.c_str(), cred_type_name.c_str(), slot_id,
             (!pin_str.empty() ? "| PIN: " : ""), pin_str.c_str(), ist_str.c_str());

    this->pending_event_.event_name = event_name;
    this->pending_event_.cred_type_name = cred_type_name;
    this->pending_event_.slot_id = slot_id;
    this->pending_event_.pin_str = pin_str;
    this->pending_event_.ts = ts;
    this->pending_event_.battery = battery;
    this->pending_event_.valid = true;

    this->set_timeout("debounce_event_commit", 200, [this]() {
      this->commit_final_event();
    });
  }

  void commit_final_event() {
    if (!this->pending_event_.valid) return;

    ESP_LOGI(TAG, ">> [COMMITTING LATEST EVENT ONLY] %s | %s (Slot %u) | Time: %s (Epoch: %" PRIu32 ")",
             this->pending_event_.event_name.c_str(),
             this->pending_event_.cred_type_name.c_str(),
             this->pending_event_.slot_id,
             format_ist_time(this->pending_event_.ts).c_str(),
             this->pending_event_.ts);

    if (this->battery_sensor) this->battery_sensor->publish_state(this->pending_event_.battery);
    if (this->last_event_sensor) this->last_event_sensor->publish_state(this->pending_event_.event_name);
    if (this->cred_type_sensor) this->cred_type_sensor->publish_state(this->pending_event_.cred_type_name);
    if (this->slot_id_sensor) this->slot_id_sensor->publish_state(std::to_string(this->pending_event_.slot_id));
    if (this->pin_code_sensor) this->pin_code_sensor->publish_state(!this->pending_event_.pin_str.empty() ? this->pending_event_.pin_str : "N/A");
    if (this->last_time_sensor) this->last_time_sensor->publish_state(format_ist_time(this->pending_event_.ts));
    if (this->epoch_time_sensor) this->epoch_time_sensor->publish_state(static_cast<float>(this->pending_event_.ts));

    this->pending_event_.valid = false;
  }
};

inline AtombergLockComponent *global_atomberg_lock = nullptr;
