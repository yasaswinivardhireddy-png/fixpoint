#include <string.h>

#include "fw.h"

typedef int (*fw_handler)(const uint8_t *payload, size_t len);

static int handle_reserved(const uint8_t *payload, size_t len)
{
	(void)payload;
	(void)len;
	return 0;
}

static const fw_handler handlers[FW_TYPE_MAX] = {
	[FW_RESERVED] = handle_reserved,
	[FW_CONFIG] = handle_config,
	[FW_TELEMETRY] = handle_telemetry,
	[FW_LOG] = handle_log,
#ifdef CONFIG_OTA
	[FW_OTA] = handle_ota,
#else
	[FW_OTA] = handle_reserved,
#endif
};

int fw_rx_frame(const uint8_t *frame, size_t len)
{
	const struct fw_frame_hdr *hdr = (const struct fw_frame_hdr *)frame;

	if (len < sizeof(*hdr))
		return -1;
	if (hdr->length > len - sizeof(*hdr))
		return -1;
	/* Safe: the type is reduced into the table before the indirect call. */
	return handlers[hdr->type % FW_TYPE_MAX](frame + sizeof(*hdr), hdr->length);
}
