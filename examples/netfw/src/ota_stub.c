#include "fw.h"

/* Built when CONFIG_OTA is disabled. */
int handle_ota(const uint8_t *payload, size_t len)
{
	(void)payload;
	(void)len;
	return -1;
}
