#include <stdlib.h>
#include <string.h>

#include "fw.h"

struct ota_chunk {
	uint32_t offset;
	uint8_t data[60];
};

struct ota_hdr {
	uint32_t count;
	uint32_t total;
};

static struct ota_chunk *ota_chunks;

int handle_ota(const uint8_t *payload, size_t len)
{
	const struct ota_hdr *hdr = (const struct ota_hdr *)payload;
	uint32_t i;

	if (len < sizeof(*hdr))
		return -1;
	/* 32-bit size arithmetic, as on the target MCU. */
	ota_chunks = malloc((uint32_t)(hdr->count * (uint32_t)sizeof(*ota_chunks)));
	for (i = 0; i < hdr->count && i < 4; i++)
		ota_chunks[i].offset = i * 60;
	return 0;
}
