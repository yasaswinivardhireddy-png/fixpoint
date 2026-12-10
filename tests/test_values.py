from conftest import entry, rules, scan_code


def test_bound_checked_against_wrong_size(tmp_path):
    r = scan_code(tmp_path, """
        struct pkt { unsigned short len; char data[256]; };
        int handle(int fd) {
            struct pkt p; char out[64];
            if (recv(fd, &p, sizeof(p), 0) <= 0) return -1;
            if (p.len > 128) return -1;
            memcpy(out, p.data, p.len);
            return out[0];
        }""")
    f = next(f for f in r.findings if f.rule == "FPX001")
    assert "bounded by 128" in f.message and f.feasibility == "sat"
    assert f.steps[0].message.startswith("source: recv()")


def test_correct_bound_is_not_reported(tmp_path):
    r = scan_code(tmp_path, """
        int ok(int fd) {
            char buf[100]; char dst[32]; unsigned n;
            recv(fd, buf, sizeof(buf), 0);
            n = (unsigned)atoi(buf);
            if (n >= sizeof(dst)) return -1;
            memcpy(dst, buf, n);
            dst[n] = 0;
            return 0;
        }""")
    assert rules(r) == []


def test_signed_length_and_format_string_and_interprocedural(tmp_path):
    r = scan_code(tmp_path, """
        static void copy(char *d, const char *s, int n) { memcpy(d, s, n); }
        int h(int fd) {
            char buf[100]; char dst[32]; int n;
            recv(fd, buf, sizeof(buf), 0);
            n = atoi(buf);
            if (n > (int)sizeof(dst)) return -1;
            printf(buf);
            copy(dst, buf, n);
            return 0;
        }""")
    assert "FPX006" in rules(r, "h")
    f = next(f for f in r.findings if f.function.startswith("copy"))
    assert f.rule == "FPX005"
    assert any("flows through the call" in s.message for s in f.steps)


def test_off_by_one_and_masked_index(tmp_path):
    r = scan_code(tmp_path, """
        int table[8];
        int set(unsigned idx, int v) { if (idx > 8) return -1; table[idx] = v; return 0; }
        int avg(const unsigned char *p) { return table[p[0] & 7]; }
        """, entries=[entry("set", p0="value"), entry("avg", p0="content")])
    assert rules(r, "set") == ["FPX004"]
    assert rules(r, "avg") == []


def test_alloc_size_overflow_and_uncontrolled_allocation(tmp_path):
    r = scan_code(tmp_path, """
        struct chunk { uint32_t off; uint8_t data[60]; };
        void *a(uint32_t count) { return malloc((uint32_t)(count * (uint32_t)sizeof(struct chunk))); }
        void *b(size_t n) { return malloc(n); }
        void *c(uint32_t count) { if (count > 16) return 0; return malloc(count * sizeof(struct chunk)); }
        void *d(uint32_t count) {
            if (count > 0xffffffffu / (uint32_t)sizeof(struct chunk)) return 0;
            return malloc((uint32_t)(count * (uint32_t)sizeof(struct chunk)));
        }
        """, entries=[entry(x, p0="value") for x in "abcd"])
    assert rules(r, "a") == ["FPX008", "FPX009"]  # wraps, and is attacker-sized even without the wrap
    assert rules(r, "b") == ["FPX009"]
    assert rules(r, "c") == []
    assert rules(r, "d") == ["FPX009"]  # an overflow check alone still allows a ~4 GB allocation
    assert "bounded only by 4294967232" in next(f.message for f in r.findings if f.function == "d")


def test_pointer_offsets_before_buffer(tmp_path):
    r = scan_code(tmp_path, """
        void under(const char *src) {
            char buf[100]; char *data = buf - 8;
            memcpy(data, src, 10);
        }""")
    f = next(f for f in r.findings if f.function == "under")
    assert f.cwe == 124


def test_command_injection_from_entry_content(tmp_path):
    r = scan_code(tmp_path, """
        void run(const char *arg) { char cmd[128]; snprintf(cmd, sizeof(cmd), "ls %s", arg); system(cmd); }
        """, entries=[entry("run", p0="content")])
    assert rules(r, "run") == ["FPX007"]
