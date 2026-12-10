#include <string.h>

#include "fw.h"

struct fw_config fw_cfg;

int handle_config(const uint8_t *payload, size_t len)
{
	const struct fw_tlv *tlv = (const struct fw_tlv *)payload;

	if (len < sizeof(*tlv) || tlv->len > len - sizeof(*tlv))
		return -1;
	/* The length is checked against the frame, not against the destination. */
	memcpy(fw_cfg.name, tlv->value, tlv->len);
	return 0;
}
