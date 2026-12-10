#include "fw.h"

int fw_sensors[FW_MAX_SENSORS];

int handle_telemetry(const uint8_t *payload, size_t len)
{
	unsigned idx;
	int value;

	if (len < 4)
		return -1;
	idx = payload[0];
	value = (payload[1] << 8) | payload[2];
	if (idx > FW_MAX_SENSORS)
		return -1;
	fw_sensors[idx] = value;
	return telemetry_average(payload);
}

/* Safe: every sensor index is masked into range. */
int telemetry_average(const uint8_t *payload)
{
	int sum = 0;

	for (unsigned i = 0; i < 4; i++)
		sum += fw_sensors[payload[i] & (FW_MAX_SENSORS - 1)];
	return sum / 4;
}
