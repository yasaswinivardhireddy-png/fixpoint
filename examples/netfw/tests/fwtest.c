/* Functional tests and proofs of concept, built with AddressSanitizer and UBSan.
 *   fwtest functional   benign inputs; passes before and after fixes
 *   fwtest poc <ID>     drives one planted bug; crashes (non-zero exit) while the bug is present
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fw.h"

static int send_frame(uint8_t type, const uint8_t *payload, uint16_t n)
{
	uint8_t frame[600];
	struct fw_frame_hdr hdr = { type, 0, n };

	memcpy(frame, &hdr, sizeof(hdr));
	memcpy(frame + sizeof(hdr), payload, n);
	return fw_rx_frame(frame, sizeof(hdr) + n);
}

static int send_tlv(uint8_t type, const char *value, uint8_t declared_len, uint8_t actual_len)
{
	uint8_t payload[300];

	payload[0] = 1;
	payload[1] = declared_len;
	memcpy(payload + 2, value, actual_len);
	return send_frame(type, payload, (uint16_t)(2 + actual_len));
}

static int check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	return ok ? 0 : 1;
}

static int functional(void)
{
	int failures = 0;
	uint8_t telem[4] = { 3, 0, 42, 1 };
	struct fw_session *s;

	failures += check(send_tlv(FW_CONFIG, "node", 4, 4) == 0 && memcmp(fw_cfg.name, "node", 4) == 0, "config name");
	failures += check(send_frame(FW_TELEMETRY, telem, 4) >= 0 && fw_sensors[3] == 42, "telemetry sample");
	failures += check(send_tlv(FW_LOG, "..hello", 7, 7) == 0, "log frame");
	s = session_open(1, 32);
	failures += check(s != NULL && session_resize(s, 64) == 0 && s->cap == 64, "session resize");
	failures += check(session_flush(s, 1) == 0 && session_flush(s, 0) == 0, "session flush");
#ifdef CONFIG_OTA
	{
		uint8_t ota[8] = { 2, 0, 0, 0, 0, 0, 0, 0 };
		failures += check(send_frame(FW_OTA, ota, 8) == 0, "ota begin");
	}
#endif
	return failures;
}

static int poc(const char *id)
{
	char long_name[64];
	struct fw_session *s;

	memset(long_name, 'A', sizeof(long_name));
	if (!strcmp(id, "B1"))
		return send_tlv(FW_CONFIG, long_name, 40, 40); /* name holds 16 bytes */
	if (!strcmp(id, "B2"))
		return send_tlv(FW_LOG, "x", 1, 1); /* t->len - 2 == -1 */
	if (!strcmp(id, "B3")) {
		uint8_t telem[4] = { FW_MAX_SENSORS, 0, 1, 0 };
		return send_frame(FW_TELEMETRY, telem, 4); /* index 8 of fw_sensors[8] */
	}
	if (!strcmp(id, "B4")) {
		s = session_open(2, 16);
		session_close(s);
		return 0;
	}
	if (!strcmp(id, "B5")) {
		s = session_open(3, 16);
		return session_resize(s, 8192);
	}
	if (!strcmp(id, "B6"))
		return session_open(4, (size_t)-1) == NULL ? 0 : 1; /* the session leaks when buf fails */
	if (!strcmp(id, "B8")) {
		char fmt[] = "..%n%n%n";
		return send_tlv(FW_LOG, fmt, (uint8_t)strlen(fmt), (uint8_t)strlen(fmt));
	}
	if (!strcmp(id, "B9")) {
		uint8_t ota[8] = { 1, 0, 0, 4, 0, 0, 0, 0 }; /* count 0x04000001: 32-bit size wraps to 64 */
		return send_frame(FW_OTA, ota, 8);
	}
	fprintf(stderr, "no proof of concept for %s\n", id);
	return 2;
}

int main(int argc, char **argv)
{
	if (argc >= 2 && !strcmp(argv[1], "functional"))
		return functional() ? 1 : 0;
	if (argc >= 3 && !strcmp(argv[1], "poc")) {
		poc(argv[2]);
		return 0;
	}
	fprintf(stderr, "usage: fwtest functional | fwtest poc <ID>\n");
	return 2;
}
