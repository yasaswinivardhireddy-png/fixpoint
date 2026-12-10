from conftest import entry, scan_code


def test_correlated_branches_are_refuted(tmp_path):
    r = scan_code(tmp_path, """
        void corr(int flag) {
            char *p = NULL;
            if (flag) { p = malloc(16); if (!p) return; }
            if (flag) p[0] = 1;
            free(p);
        }""")
    assert [f.function for f in r.findings] == []
    assert any(f.function == "corr" and f.feasibility == "unsat" for f in r.refuted)


def test_refutation_can_be_disabled(tmp_path):
    r = scan_code(tmp_path, """
        void corr(int flag) {
            char *p = NULL;
            if (flag) { p = malloc(16); if (!p) return; }
            if (flag) p[0] = 1;
            free(p);
        }""", refute=False)
    assert any(f.function == "corr" for f in r.findings)


def test_wraparound_witness(tmp_path):
    r = scan_code(tmp_path, """
        struct req { unsigned int off; unsigned int len; char data[200]; };
        int wrap(int fd) {
            struct req q; char buf[64];
            if (recv(fd, &q, sizeof(q), 0) != sizeof(q)) return -1;
            if (q.off + q.len > sizeof(buf)) return -1;
            memcpy(buf + q.off, q.data, q.len);
            return buf[0];
        }""")
    f = next(f for f in r.findings if f.rule == "FPX001")
    w = f.witness
    assert w["q.len"] > 64 and (w["q.off"] + w["q.len"]) % (1 << 32) <= 64


def test_loop_that_runs_once_is_refuted(tmp_path):
    r = scan_code(tmp_path, """
        void once(void) {
            int i, data = -1;
            int buf[10] = {0};
            for (i = 0; i < 1; i++) data = 7;
            if (data < 10) buf[data] = 1;
        }""")
    assert not [f for f in r.findings if f.function == "once"]


def test_witness_uses_caller_parameter_ranges(tmp_path):
    r = scan_code(tmp_path, """
        struct tlv { uint8_t type; uint8_t len; uint8_t value[]; };
        static int copy_value(char *dst, int dstlen, const struct tlv *t, int hdr) {
            int n = t->len - hdr;
            if (n > dstlen) return -1;
            memcpy(dst, t->value + hdr, n);
            return n;
        }
        int handle(const uint8_t *payload) { char msg[32]; return copy_value(msg, 31, (const struct tlv *)payload, 2); }
        """, entries=[entry("handle", p0="content")])
    f = next(f for f in r.findings if f.rule == "FPX005")
    assert f.witness["hdr"] == 2 and f.witness["dstlen"] == 31 and f.witness["t->len"] < 2
