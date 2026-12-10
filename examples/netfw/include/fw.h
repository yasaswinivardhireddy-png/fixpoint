/* Telemetry gateway firmware: frames arrive from the radio and are dispatched by type. */
#ifndef FW_H
#define FW_H

#include <stddef.h>
#include <stdint.h>

#define FW_MAX_SENSORS 8
#define FW_NAME_LEN 16
#define FW_MAX_SESSIONS 4

enum fw_type { FW_RESERVED = 0, FW_CONFIG = 1, FW_TELEMETRY = 2, FW_LOG = 3, FW_OTA = 4, FW_TYPE_MAX = 5 };

struct fw_frame_hdr {
	uint8_t type;
	uint8_t flags;
	uint16_t length; /* payload bytes after the header */
};

struct fw_tlv {
	uint8_t type;
	uint8_t len;
	uint8_t value[];
};

struct fw_config {
	char name[FW_NAME_LEN];
	uint32_t interval;
};

struct fw_session {
	int id;
	char *buf;
	size_t cap;
};

int fw_rx_frame(const uint8_t *frame, size_t len);
int handle_config(const uint8_t *payload, size_t len);
int handle_telemetry(const uint8_t *payload, size_t len);
int handle_log(const uint8_t *payload, size_t len);
int handle_ota(const uint8_t *payload, size_t len);
int tlv_copy_value(char *dst, int dstlen, const struct fw_tlv *t, int hdr);
int telemetry_average(const uint8_t *payload);

struct fw_session *session_open(int id, size_t cap);
int session_resize(struct fw_session *s, size_t cap);
int session_flush(struct fw_session *s, int verbose);
void session_close(struct fw_session *s);
void log_event(const char *msg);

extern struct fw_config fw_cfg;
extern int fw_sensors[FW_MAX_SENSORS];
extern struct fw_session *fw_sessions[FW_MAX_SESSIONS];

#endif
