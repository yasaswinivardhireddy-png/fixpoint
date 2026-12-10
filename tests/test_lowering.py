from conftest import BASE_ARGS, PRELUDE

from fixpoint.frontend.lower import literal_length
from fixpoint.frontend.parse import CompileCommand, parse_program
from fixpoint.ir import AddrOf, Branch, Call, Const, Return, Store


def lower(tmp_path, code):
    p = tmp_path / "l.c"
    p.write_text(PRELUDE + code)
    return parse_program([CompileCommand(str(p), str(tmp_path), BASE_ARGS)], [str(tmp_path)])


def instrs(f):
    return [ins for b in f.blocks for ins in b.all()]


def test_control_flow_and_constants(tmp_path):
    prog = lower(tmp_path, """
        #define N 64
        int f(int x) {
            char buf[N];
            int s = 0;
            for (int i = 0; i < x; i++) { if (i == 3) continue; s += i; }
            while (s > 100) s /= 2;
            switch (x) { case 1: case 2: s++; break; default: s--; }
            if (x) goto out;
            s = sizeof(buf) - 1;
        out:
            return s ?: 7;
        }""")
    f = prog.functions["f"]
    assert prog.health[0].error_count == 0
    assert sum(isinstance(i, Branch) for i in instrs(f)) >= 6
    assert any(isinstance(i, Return) for i in instrs(f))
    # sizeof(buf) - 1 is folded to a constant
    assert any(getattr(i, "src", None) == Const(63, i.src.ctype) for i in instrs(f) if hasattr(i, "src")
               and isinstance(i.src, Const))


def test_designated_initializers_bind_function_pointers(tmp_path):
    prog = lower(tmp_path, """
        struct ops { int (*write)(int); int (*read)(int); };
        static int w(int x) { return x; }
        static int r(int x) { return -x; }
        static const struct ops my_ops = { .read = r, .write = w };
        """)
    stores = [i for i in instrs(prog.init) if isinstance(i, Store)]
    targets = {s.src.name.split("@")[0] for s in stores if hasattr(s.src, "name")}
    assert {"w", "r"} <= targets


def test_statement_expressions_and_calls(tmp_path):
    prog = lower(tmp_path, """
        int g(int a, int b) { int m = ({ int _a = a; _a < b ? _a : b; }); return m; }
        int h(char *p) { return (int)strlen(p) + g(1, 2); }""")
    calls = [i for i in instrs(prog.functions["h"]) if isinstance(i, Call)]
    assert [c.name for c in calls] == ["strlen", "g"]
    assert calls[0].arg_text == ["p"]


def test_address_taken_locals_live_in_memory(tmp_path):
    prog = lower(tmp_path, """
        void set(int *p);
        int k(void) { int v = 1; set(&v); return v; }""")
    f = prog.functions["k"]
    assert any(isinstance(i, AddrOf) and i.var.name == "v" for i in instrs(f))


def test_literal_length():
    assert literal_length('""') == 0
    assert literal_length('"abc"') == 3
    assert literal_length('L"AAAA"') == 4
    assert literal_length(r'"a\n\x41\101"') == 4
    assert literal_length('"ab" "cd"') == 4
    assert literal_length("MACRO") is None
