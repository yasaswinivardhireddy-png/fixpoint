#include <string.h>

#include "fw.h"

/* Copies a TLV value that starts after a sub-header of hdr bytes. */
int tlv_copy_value(char *dst, int dstlen, const struct fw_tlv *t, int hdr)
{
	int n = t->len - hdr;

	if (n > dstlen)
		return -1;
	memcpy(dst, t->value + hdr, n);
	return n;
}
