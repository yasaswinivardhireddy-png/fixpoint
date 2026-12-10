from conftest import BASE_ARGS, rules, scan_code

from fixpoint.engine import ScanConfig, scan
from fixpoint.frontend.parse import CompileCommand


def test_lifetime_bugs(tmp_path):
    r = scan_code(tmp_path, """
        struct holder { char *first; };
        static void sink_free(char *p) { free(p); }
        static void sink_struct(struct holder h) { free(h.first); }
        int uaf(void) { char *p = malloc(10); if (!p) return -1; free(p); return p[0]; }
        int dfree(void) { char *p = malloc(10); if (!p) return -1; sink_free(p); free(p); return 0; }
        int dfree2(void) { struct holder h; char *d = malloc(4); if (!d) return 1; free(d); h.first = d;
                           sink_struct(h); return 0; }
        int leak(int n) { char *a = malloc(16); char *b; if (!a) return -1; b = malloc(n);
                          if (!b) return -1; free(a); free(b); return 0; }
        int unchecked(void) { int *p = malloc(sizeof(int)); *p = 5; free(p); return 0; }
        int nul(void) { int *p = NULL; return *p; }
        void stackfree(void) { char buf[10]; free(buf); }
        int ok(void) { char *p = malloc(8); if (p == NULL) return -1; p[0] = 1; free(p); p = NULL; free(p);
                       return 0; }
        """)
    assert rules(r, "uaf") == ["FPX010"]
    assert rules(r, "dfree") == ["FPX011"]
    assert rules(r, "dfree2") == ["FPX011"]
    assert rules(r, "leak") == ["FPX012"]
    assert rules(r, "unchecked") == ["FPX014"]
    assert rules(r, "nul") == ["FPX013"]
    assert rules(r, "stackfree") == ["FPX015"]
    assert rules(r, "ok") == []


def test_allocation_wrapper_and_null_check_after_dereference(tmp_path):
    r = scan_code(tmp_path, """
        struct node { int v; struct node *next; };
        struct node *mk(void) { struct node *n = malloc(sizeof(*n)); if (!n) return NULL; n->next = NULL; return n; }
        int use(void) { struct node *n = mk(); n->v = 1; free(n); return 0; }
        int late(struct node *n) { int v = n->v; if (n == NULL) return -1; return v; }
        """)
    assert rules(r, "use") == ["FPX014"]
    assert rules(r, "late") == ["FPX017"]


def test_ownership_transfer_is_not_a_leak(tmp_path):
    r = scan_code(tmp_path, """
        struct s { char *buf; };
        struct s *table[4];
        int open_one(int id) { struct s *x = malloc(sizeof(*x)); if (!x) return -1; table[id & 3] = x; return 0; }
        struct s *give(void) { struct s *x = malloc(sizeof(*x)); return x; }
        """)
    assert rules(r) == []


def test_format_string_arguments_are_dereferenced(tmp_path):
    r = scan_code(tmp_path, """
        static void show(const char *s) { if (s != NULL) printf("[%5.*s] %s\\n", 3, s, s); }
        static char *freed_copy(void) { char *c = malloc(4); if (!c) return NULL; c[0] = 0; free(c); return c; }
        void direct(void) { char *p = malloc(4); if (!p) return; p[0] = 0; free(p); printf("%d %s\\n", 1, p); }
        void via_helper(void) { char *p = malloc(4); if (!p) return; p[0] = 0; free(p); show(p); }
        void returned(void) { show(freed_copy()); }
        void pointer_only(void) { char *p = malloc(4); if (!p) return; free(p); printf("%p %%s\\n", (void *)p); }
        """)
    assert rules(r, "direct") == ["FPX010"]
    assert rules(r, "via_helper") == ["FPX010"]
    assert rules(r, "returned") == ["FPX010"]
    assert rules(r, "pointer_only") == []

def test_static_inline_helpers_in_headers_use_library_models(tmp_path_factory):
    # Linux 6.10+ kzalloc() expands to a static inline kzalloc_noprof() defined in a header outside the project.
    inc = tmp_path_factory.mktemp("include")
    (inc / "slab.h").write_text(
        "typedef unsigned long size_t;\n"
        "void *__kmalloc_noprof(size_t size, unsigned int flags);\n"
        "static inline void *kzalloc_noprof(size_t size, unsigned int flags)\n"
        "{ return __kmalloc_noprof(size, flags | 0x100u); }\n")
    proj = tmp_path_factory.mktemp("module")
    src = proj / "m.c"
    src.write_text('#include "slab.h"\nstruct ctx { int count; };\n'
                   "int open_ctx(void) { struct ctx *c = kzalloc_noprof(sizeof(*c), 0); c->count = 0; return 0; }\n")
    result = scan([CompileCommand(str(src), str(proj), BASE_ARGS + ["-I", str(inc)])],
                  ScanConfig(root=str(proj), roots=[str(proj)]))
    assert rules(result, "open_ctx") == ["FPX012", "FPX014"]
