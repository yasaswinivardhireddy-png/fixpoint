#include <stdio.h>
#include <string.h>

#include "fw.h"

void log_event(const char *msg)
{
	printf(msg);
	printf("\n");
}

int handle_log(const uint8_t *payload, size_t len)
{
	char msg[32];
	const struct fw_tlv *tlv = (const struct fw_tlv *)payload;
	int n;

	if (len < sizeof(*tlv) || tlv->len > len - sizeof(*tlv))
		return -1;
	n = tlv_copy_value(msg, sizeof(msg) - 1, tlv, 2);
	if (n < 0)
		return -1;
	/* Safe: n is at most sizeof(msg) - 1 here. */
	msg[n] = '\0';
#ifdef CONFIG_LOG_REMOTE
	log_event(msg);
#endif
	return 0;
}
