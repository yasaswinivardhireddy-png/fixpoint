#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fw.h"

struct fw_session *fw_sessions[FW_MAX_SESSIONS];

struct fw_session *session_open(int id, size_t cap)
{
	struct fw_session *s = malloc(sizeof(*s));

	if (!s)
		return NULL;
	s->id = id;
	s->cap = cap;
	s->buf = malloc(cap);
	if (!s->buf)
		return NULL;
	/* Not a leak: the session is owned by the table from here on. */
	fw_sessions[(unsigned)id % FW_MAX_SESSIONS] = s;
	return s;
}

int session_resize(struct fw_session *s, size_t cap)
{
	char *nbuf = malloc(cap);

	if (!nbuf)
		return -1;
	memcpy(nbuf, s->buf, s->cap < cap ? s->cap : cap);
	free(s->buf);
	if (cap > 4096)
		goto too_big;
	s->buf = nbuf;
	s->cap = cap;
	return 0;
too_big:
	free(nbuf);
	free(s->buf);
	s->buf = NULL;
	return -1;
}

/* Safe: line is only used when it was allocated (the two checks are correlated). */
int session_flush(struct fw_session *s, int verbose)
{
	char *line = NULL;

	if (verbose) {
		line = malloc(64);
		if (!line)
			return -1;
	}
	if (s->buf)
		memset(s->buf, 0, s->cap);
	if (verbose) {
		snprintf(line, 64, "flushed session %d", s->id);
		puts(line);
		free(line);
	}
	return 0;
}

void session_close(struct fw_session *s)
{
	fw_sessions[(unsigned)s->id % FW_MAX_SESSIONS] = NULL;
	free(s->buf);
	free(s);
	printf("closed session %d\n", s->id);
}
