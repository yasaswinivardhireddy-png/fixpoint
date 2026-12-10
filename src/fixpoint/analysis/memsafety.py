"""Object-lifetime and nullness analysis: use-after-free, double free, memory leaks, NULL dereferences and frees
of non-heap memory.

Pointer values carry *roots*: the allocation site they come from (``alloc``), an access path relative to the
function's parameters or globals (``ap``, e.g. ``('$0', '*', 'next')``), a stack or global object, or unknown.
Each root has a set of possible states (allocated ``A``, freed ``F``, not allocated ``N``). Functions are summarized
bottom-up by the access paths they free, dereference or let escape, and by what they return, so callers see
frees and uses that happen inside callees (including through function pointers resolved by points-to).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..findings import Finding, Step
from ..ir import (
    AddrOf,
    Assign,
    BinOp,
    Branch,
    Call,
    Const,
    FieldAddr,
    FuncRef,
    Function,
    Havoc,
    IndexAddr,
    Load,
    Program,
    Return,
    Store,
    UnOp,
    Var,
)
from ..models import (
    ALLOCATORS,
    DEALLOCATORS,
    DEREFS,
    FORMAT_SINKS,
    NO_ESCAPE,
    PURE,
    RETURNS_ARG,
    VA_LIST_FORMATS,
    string_conversions,
)
from .dataflow import sccs, solve
from .pointsto import PointsTo, site_id

UNKNOWN_ROOT = ("unknown",)
MAYBE_NULL_RETURNS = {"getenv", "strchr", "strrchr", "strstr", "fopen", "memchr", "strpbrk", "wcschr", "wcsstr"}


def default_state(root) -> frozenset:
    return frozenset({"N"}) if root[0] == "alloc" else frozenset({"A"})


def literal_of(f: Function, op) -> str | None:
    """Spelling of the string literal an operand points into, following temporaries back to their definitions."""
    for _ in range(8):
        if not isinstance(op, Var):
            return None
        if op.kind == "string":
            return op.init_str
        d = f.defs.get(op)
        if isinstance(d, AddrOf):
            op = d.var
        elif isinstance(d, IndexAddr):
            op = d.base
        elif isinstance(d, Assign):
            op = d.src
        elif op in f.conv:
            op = f.conv[op]
        else:
            return None
    return None


@dataclass
class Summary:
    frees: dict = field(default_factory=dict)  # access path -> (loc, function) freed on every path
    derefs: dict = field(default_factory=dict)  # access path -> (loc, function) dereferenced on some path
    nderefs: dict = field(default_factory=dict)  # dereferenced without first checking it for NULL
    escapes: set = field(default_factory=set)
    returns_alloc: bool = False
    ret_states: frozenset = frozenset()
    ret_null: str | None = None  # "N" (always NULL), "M" (maybe NULL)
    ret_ap: tuple | None = None
    alloc_loc: tuple | None = None

    def key(self):
        return (tuple(sorted(self.frees)), tuple(sorted(self.derefs)), tuple(sorted(self.nderefs)),
                tuple(sorted(self.escapes)), self.returns_alloc, self.ret_states, self.ret_null, self.ret_ap)


class MState:
    __slots__ = ("roots", "croots", "obj", "esc", "null", "ev", "alias")

    def __init__(self):
        self.roots: dict = {}
        self.croots: dict = {}
        self.obj: dict = {}
        self.esc: frozenset = frozenset()
        self.null: dict = {}
        self.ev: dict = {}
        self.alias: dict = {}  # cell -> cell it was struct-copied from

    def copy(self) -> MState:
        s = MState()
        s.roots, s.croots, s.obj = dict(self.roots), dict(self.croots), dict(self.obj)
        s.esc, s.null, s.ev, s.alias = self.esc, dict(self.null), dict(self.ev), dict(self.alias)
        return s

    def key(self):
        return (self.roots, self.croots, self.obj, self.esc, self.null, self.alias)

    def __eq__(self, other) -> bool:
        return isinstance(other, MState) and self.key() == other.key()

    def state(self, root) -> frozenset:
        return self.obj.get(root, default_state(root))

    def kill_root(self, var) -> None:
        for d in (self.croots, self.null):
            for k in [k for k in d if isinstance(k, tuple) and k[0] is var and len(k) > 1]:
                del d[k]

    def kill_extending(self, cell) -> None:
        n = len(cell)
        for d in (self.croots, self.null):
            for k in [k for k in d if isinstance(k, tuple) and len(k) > n and k[:n] == cell]:
                del d[k]


def _join_null(a, b):
    if a == b:
        return a
    if a in ("N", "M") or b in ("N", "M"):
        return "M"
    if {a, b} == {"D", "NN"}:
        return "NN"
    return None


def join_states(a: MState, b: MState) -> MState:
    s = MState()
    for k in a.roots.keys() | b.roots.keys():
        s.roots[k] = a.roots.get(k, frozenset()) | b.roots.get(k, frozenset())
    for k in a.croots.keys() & b.croots.keys():
        s.croots[k] = a.croots[k] | b.croots[k]
    for k in a.obj.keys() | b.obj.keys():
        s.obj[k] = a.state(k) | b.state(k)
    s.esc = a.esc | b.esc
    s.alias = {k: v for k, v in a.alias.items() if b.alias.get(k) == v}
    for k in a.null.keys() | b.null.keys():
        v = _join_null(a.null.get(k), b.null.get(k))
        if v is not None:
            s.null[k] = v
    s.ev = {**b.ev, **a.ev}
    for k, v in b.ev.items():
        if v[0] == "free" and s.ev[k][0] != "free":
            s.ev[k] = v
    return s


class MemSafety:
    def __init__(self, program: Program, pt: PointsTo, dead_edges: dict | None = None):
        self.p = program
        self.pt = pt
        self.dead = dead_edges or {}
        self.graph = pt.callgraph()
        self.summaries: dict = {}
        self.findings: list[Finding] = []
        self.reported: set = set()
        self.report = False
        self.collect = False
        self.managed: set = set()
        self.alloc_info: dict = {}  # site -> (loc, function, allocator, (block, index))
        self.globals_by_name = {v.name: v for v in program.globals.values()}
        self.cur = Summary()
        self.ret_states: list = []
        self.ret_info: list = []
        self.deref_loc: dict = {}

    # ------------------------------------------------------------------ driver
    def run(self) -> list[Finding]:
        names = list(self.p.functions)
        comps = sccs(names, lambda n: [m for m in self.graph.get(n, ()) if m in self.p.functions])
        for comp in comps:
            recursive = len(comp) > 1 or comp[0] in self.graph.get(comp[0], ())
            for _ in range(4 if recursive else 1):
                changed = False
                for n in comp:
                    old = self.summaries.get(n)
                    new = self.analyze(self.p.functions[n])
                    self.summaries[n] = new
                    changed |= old is None or old.key() != new.key()
                if not changed:
                    break
        for comp in comps:
            for n in comp:
                self.analyze(self.p.functions[n], report=True)
        return self.findings

    def analyze(self, f: Function, report: bool = False) -> Summary:
        self.cur = Summary()
        self.ret_states, self.ret_info = [], []
        states = solve(f, self)
        self.report, self.collect = report, True
        try:
            for bid in sorted(states):
                self.transfer(f, f.blocks[bid], states[bid])
        finally:
            self.report = self.collect = False
        return self.finish(f)

    def finish(self, f: Function) -> Summary:
        s = self.cur
        exit_state = None
        for st in self.ret_states:
            exit_state = st if exit_state is None else join_states(exit_state, st)
        if exit_state is not None:
            for r, states in exit_state.obj.items():
                if r[0] == "ap" and states == frozenset({"F"}):
                    ev = exit_state.ev.get(r)
                    s.frees[r[1]] = (ev[1], ev[2]) if ev else ((f.file, f.line, 0), f.name)
        values = [info for info in self.ret_info if info[0] or info[1]]
        if values:
            all_alloc = all(all(r[0] == "alloc" for r in roots) for roots, _n, _s in values)
            any_alloc = any(roots for roots, _n, _s in values)
            nulls = [n for _r, n, _s in values]
            if all_alloc and any_alloc:
                s.returns_alloc = True
                states = frozenset()
                for _roots, _n, st in values:
                    for v in st.values():
                        states |= v
                s.ret_states = states - {"N"} or frozenset({"A"})
                first = next(r for roots, _n, _s in values for r in roots)
                s.alloc_loc = self.alloc_info.get(first[1], (None,))[0]
            if all(n == "N" for n in nulls):
                s.ret_null = "N"
            elif any(n in ("N", "M") for n in nulls):
                s.ret_null = "M"
            aps = {r[1] for roots, _n, _s in values for r in roots if r[0] == "ap"}
            if len(aps) == 1 and all(roots and all(r[0] == "ap" for r in roots) for roots, _n, _s in values):
                s.ret_ap = next(iter(aps))
        return s

    # ------------------------------------------------------------------ dataflow protocol
    def entry(self, f: Function) -> MState:
        st = MState()
        for p in f.params:
            if p.ctype.kind == "ptr":
                st.roots[p] = frozenset({("ap", (f"${p.index}",))})
        return st

    def join(self, a: MState, b: MState) -> MState:
        return join_states(a, b)

    def widen(self, old: MState, new: MState) -> MState:
        return new

    def equal(self, a: MState, b: MState) -> bool:
        return a == b

    def transfer(self, f: Function, block, st: MState) -> MState:
        st = st.copy()
        for idx, ins in enumerate(block.instrs):
            self.step(f, block, idx, ins, st)
        if isinstance(block.term, Return):
            self.on_return(f, block, len(block.instrs), block.term, st)
        elif isinstance(block.term, Branch) and self.report:
            self.check_after_deref(f, block, st)
        return st

    def check_after_deref(self, f: Function, block, st: MState) -> None:
        """Reports `if (p == NULL)` when p was already dereferenced on every path to the check."""
        cond = block.term.cond
        for _ in range(6):
            d = f.defs.get(cond) if isinstance(cond, Var) and cond.kind == "temp" else None
            if isinstance(d, UnOp) and d.op == "!":
                cond = d.a
                continue
            break
        d = f.defs.get(cond) if isinstance(cond, Var) and cond.kind == "temp" else None
        x = cond
        if isinstance(d, BinOp) and d.op in ("==", "!="):
            if isinstance(d.b, Const) and d.b.value == 0:
                x = d.a
            elif isinstance(d.a, Const) and d.a.value == 0:
                x = d.b
            else:
                return
        elif d is not None and not (isinstance(d, Assign) and cond in f.conv):
            return
        if not (isinstance(x, Var) and (x.ctype.kind == "ptr" or x in st.roots)):
            return
        if self.null_of(f, x, st) != "D":
            return
        key = x if x.kind != "temp" else f.vcell.get(x)
        loc = self.deref_loc.get((f.name, x)) or next(
            (v for (fn, k), v in self.deref_loc.items() if fn == f.name and (k is key or
                                                                             f.value_cell(k) == key)), None)
        msg = "pointer is checked for NULL after it was already dereferenced" + (f" at line {loc[1]}" if loc else "")
        steps = ([Step(*loc, "dereferenced here", f.name)] if loc else []) + [Step(*block.term.loc, msg, f.name)]
        self.emit("FPX017", f, block, len(block.instrs), block.term, msg, steps, confidence="medium",
                  condition={"kind": "reach"})

    def edge(self, f: Function, block, succ: int, st: MState):
        if (block.id, succ) in self.dead.get(f.name, ()):
            return None  # infeasible according to the interval analysis
        t = block.term
        if not isinstance(t, Branch) or t.t == t.f:
            return st
        return self.refine(f, t.cond, succ == t.t, st)

    # ------------------------------------------------------------------ pointer facts
    def roots_of(self, f: Function, x, st: MState) -> frozenset:
        if not isinstance(x, Var):
            return frozenset()
        r = st.roots.get(x)
        if r is not None:
            return r
        if x.kind == "param" and x.ctype.kind == "ptr":
            return frozenset({("ap", (f"${x.index}",))})
        if x.kind == "temp":
            cell = f.vcell.get(x)
            if cell is not None:
                return self.cell_roots(f, cell, st)
        return frozenset({UNKNOWN_ROOT})

    def null_of(self, f: Function, x, st: MState) -> str | None:
        if isinstance(x, Const):
            return "N" if x.value == 0 else "NN"
        if not isinstance(x, Var):
            return "NN" if isinstance(x, FuncRef) else None
        n = st.null.get(x)
        if n is None and x.kind == "temp":
            cell = f.vcell.get(x)
            if cell is not None:
                n = st.null.get(cell)
        return n

    def put_null(self, f: Function, x, status: str | None, st: MState) -> None:
        if not isinstance(x, Var):
            return
        if status is None:
            st.null.pop(x, None)
        else:
            st.null[x] = status
        if x.kind == "temp":
            src = f.conv.get(x)
            if src is not None:
                self.put_null(f, src, status, st)
                return
            cell = f.vcell.get(x)
            if cell is not None and len(cell) > 1:
                if status is None:
                    st.null.pop(cell, None)
                else:
                    st.null[cell] = status
            elif cell is not None and isinstance(cell[0], Var) and cell[0] is not x:
                self.put_null(f, cell[0], status, st)

    def cell_ap(self, f: Function, cell: tuple, st: MState):
        root, rest = cell[0], cell[1:]
        if not isinstance(root, Var):
            return None
        if root.kind == "param":
            return (f"${root.index}",) + rest
        if root.kind == "global":
            return ("@" + root.name,) + rest
        if not root.mem:
            rs = st.roots.get(root)
            if rs is None and root.kind == "temp":
                vc = f.vcell.get(root)
                return self.cell_ap(f, vc + rest, st) if vc is not None and len(vc) + len(rest) < 10 else None
            if rs is not None and len(rs) == 1:
                r = next(iter(rs))
                if r[0] == "ap" and len(r[1]) + len(rest) <= 8:
                    return r[1] + rest
        return None

    def cell_roots(self, f: Function, cell: tuple, st: MState, depth: int = 0) -> frozenset:
        r = st.croots.get(cell)
        if r is not None:
            return r
        if depth < 4:
            for i in range(len(cell), 0, -1):
                src = st.alias.get(cell[:i])
                if src is not None:
                    return self.cell_roots(f, src + cell[i:], st, depth + 1)
        ap = self.cell_ap(f, cell, st)
        return frozenset({("ap", ap)}) if ap is not None else frozenset({UNKNOWN_ROOT})

    def resolve(self, f: Function, ins: Call, ap: tuple, st: MState):
        head = ap[0]
        if head.startswith("$"):
            i = int(head[1:])
            if i >= len(ins.args):
                return frozenset(), None
            a = ins.args[i]
            if len(ap) == 1:
                return self.roots_of(f, a, st), self.null_of(f, a, st)
            if ap[1] != "*":
                return frozenset({UNKNOWN_ROOT}), None
            base = f.deref_cell(a)
            if base is None:
                return frozenset({UNKNOWN_ROOT}), None
            cell = base + ap[2:]
            return self.cell_roots(f, cell, st), st.null.get(cell)
        if head.startswith("@"):
            g = self.globals_by_name.get(head[1:])
            if g is None:
                return frozenset({("ap", ap)}), None
            cell = (g,) + ap[1:]
            return self.cell_roots(f, cell, st), st.null.get(cell)
        return frozenset({UNKNOWN_ROOT}), None

    # ------------------------------------------------------------------ refinement
    def refine(self, f: Function, cond, truth: bool, st: MState, depth: int = 0):
        if isinstance(cond, Const):
            return st if bool(cond.value) == truth else None
        if not isinstance(cond, Var) or depth > 6:
            return st
        d = f.defs.get(cond) if cond.kind == "temp" else None
        if isinstance(d, UnOp) and d.op == "!":
            return self.refine(f, d.a, not truth, st, depth + 1)
        if isinstance(d, BinOp) and d.op in ("==", "!="):
            if isinstance(d.b, Const) and d.b.value == 0:
                x = d.a
            elif isinstance(d.a, Const) and d.a.value == 0:
                x = d.b
            else:
                return st
            if not (isinstance(x, Var) and (x.ctype.kind == "ptr" or x in st.roots)):
                return st
            return self.set_null(f, x, "N" if (d.op == "==") == truth else "NN", st)
        if isinstance(d, Assign) and cond in f.conv:
            return self.refine(f, d.src, truth, st, depth + 1)
        if cond.ctype.kind == "ptr" or cond in st.roots:
            return self.set_null(f, cond, "NN" if truth else "N", st)
        return st

    def set_null(self, f: Function, x, status: str, st: MState):
        cur = self.null_of(f, x, st)
        if (status == "N" and cur == "NN") or (status == "NN" and cur == "N"):
            return None
        st = st.copy()
        self.put_null(f, x, status, st)
        for r in self.roots_of(f, x, st):
            if r[0] != "alloc":
                continue
            states = st.state(r)
            if status == "N":
                st.obj[r] = frozenset({"N"}) if states & {"A", "N"} else states
            elif "N" in states and len(states) > 1:
                st.obj[r] = states - {"N"}
        return st

    # ------------------------------------------------------------------ transfer
    def is_ptr(self, x, st: MState) -> bool:
        return isinstance(x, Var) and (x.ctype.kind == "ptr" or x in st.roots)

    def step(self, f: Function, block, idx: int, ins, st: MState) -> None:
        if isinstance(ins, Assign):
            d, s = ins.dst, ins.src
            if isinstance(s, Var):
                if self.is_ptr(s, st) or d.ctype.kind == "ptr":
                    st.roots[d] = self.roots_of(f, s, st)
                    self.put_null(f, d, self.null_of(f, s, st), st)
            elif isinstance(s, Const):
                if d.ctype.kind == "ptr" or s.ctype.kind == "ptr":
                    st.roots[d] = frozenset()
                    st.null[d] = "N" if s.value == 0 else "NN"
            elif isinstance(s, FuncRef):
                st.roots[d] = frozenset()
                st.null[d] = "NN"
            if d.kind != "temp":
                st.kill_root(d)
        elif isinstance(ins, BinOp):
            if ins.dst.ctype.kind == "ptr":
                rs = frozenset()
                for x in (ins.a, ins.b):
                    if self.is_ptr(x, st):
                        rs |= self.roots_of(f, x, st)
                st.roots[ins.dst] = rs or frozenset({UNKNOWN_ROOT})
                st.null.pop(ins.dst, None)
        elif isinstance(ins, AddrOf):
            v = ins.var
            kind = "stack" if v.kind in ("local", "param") else ("str" if v.kind == "string" else "global")
            st.roots[ins.dst] = frozenset({(kind, v)})
            st.null[ins.dst] = "NN"
        elif isinstance(ins, (FieldAddr, IndexAddr)):
            self.deref(f, block, idx, ins, ins.base, st)
            st.roots[ins.dst] = self.roots_of(f, ins.base, st) if isinstance(ins.base, Var) else frozenset()
            st.null[ins.dst] = "NN"
        elif isinstance(ins, Load):
            if self.direct(f, ins.addr):
                self.deref(f, block, idx, ins, ins.addr, st)
            if ins.dst.ctype.kind == "ptr":
                if ins.cell is not None:
                    st.roots[ins.dst] = self.cell_roots(f, ins.cell, st)
                    n = st.null.get(ins.cell)
                    if n is None:
                        st.null.pop(ins.dst, None)
                    else:
                        st.null[ins.dst] = n
                else:
                    st.roots[ins.dst] = frozenset({UNKNOWN_ROOT})
        elif isinstance(ins, Store):
            if self.direct(f, ins.addr):
                self.deref(f, block, idx, ins, ins.addr, st)
            cell = ins.cell
            src = ins.src
            if cell is not None:
                st.kill_extending(cell)
            if self.is_ptr(src, st):
                rs = self.roots_of(f, src, st)
                if cell is not None:
                    st.croots[cell] = rs
                    n = self.null_of(f, src, st)
                    if n is None:
                        st.null.pop(cell, None)
                    else:
                        st.null[cell] = n
                if not self.local_cell(cell):
                    self.escape(rs, st)
            elif isinstance(src, Const) and cell is not None:
                st.croots[cell] = frozenset()
                if src.value == 0:
                    st.null[cell] = "N"
                else:
                    st.null.pop(cell, None)
            elif cell is not None:
                st.croots.pop(cell, None)
                st.null.pop(cell, None)
        elif isinstance(ins, Call):
            self.call(f, block, idx, ins, st)
        elif isinstance(ins, Havoc):
            if ins.dst.ctype.kind == "ptr":
                st.roots[ins.dst] = frozenset({UNKNOWN_ROOT})

    def direct(self, f: Function, addr) -> bool:
        """True when ``addr`` is a pointer value (``*p``), not an address computed from a variable or field."""
        if not isinstance(addr, Var):
            return isinstance(addr, Const)
        d = f.defs.get(addr) if addr.kind == "temp" else None
        return not isinstance(d, (AddrOf, FieldAddr, IndexAddr))

    def local_cell(self, cell) -> bool:
        return cell is not None and "*" not in cell and isinstance(cell[0], Var) and cell[0].kind == "local"

    def escape(self, roots: frozenset, st: MState) -> None:
        keep = frozenset(r for r in roots if r[0] in ("alloc", "ap"))
        if keep:
            st.esc = st.esc | keep
            if self.collect:
                for r in keep:
                    if r[0] == "ap":
                        self.cur.escapes.add(r[1])

    def deref(self, f: Function, block, idx: int, ins, ptr, st: MState, callee: str | None = None,
              callee_loc: tuple | None = None) -> None:
        if isinstance(ptr, Const):
            if ptr.value == 0 and self.report:
                self.emit("FPX013", f, block, idx, ins, "NULL pointer is dereferenced",
                          [Step(*ins.loc, "NULL pointer is dereferenced", f.name)], condition={"kind": "reach"})
            return
        if not isinstance(ptr, Var):
            return
        n = self.null_of(f, ptr, st)
        roots = self.roots_of(f, ptr, st)
        if self.collect:
            for r in roots:
                if r[0] == "ap":
                    where_ = (callee_loc or ins.loc, f.name if callee is None else callee)
                    self.cur.derefs.setdefault(r[1], where_)
                    if n != "NN":
                        self.cur.nderefs.setdefault(r[1], where_)
        if self.report:
            where = f" (inside {callee.split('@')[0]}() at line {callee_loc[1]})" if callee and callee_loc else ""
            if n == "N":
                msg = "pointer that is NULL on this path is dereferenced" + where
                self.emit("FPX013", f, block, idx, ins, msg, self.null_steps(f, ptr, ins, msg, st),
                          condition={"kind": "null", "value": ptr})
            elif n == "M":
                alloc = sorted(r[1] for r in roots if r[0] == "alloc")
                if alloc:
                    info = self.alloc_info.get(alloc[0])
                    what = f"{info[2]}()" if info else "an allocation"
                    msg = f"result of {what} is dereferenced without a NULL check" + where
                    steps = ([Step(*info[0], f"{what} can return NULL", info[1])] if info else []) + \
                        [Step(*ins.loc, msg, f.name)]
                    self.emit("FPX014", f, block, idx, ins, msg, steps,
                              events=[info[3]] if info and info[3] and info[1] == f.name else [],
                              condition={"kind": "null", "value": ptr})
                else:
                    msg = "pointer that may be NULL is dereferenced" + where
                    self.emit("FPX013", f, block, idx, ins, msg, self.null_steps(f, ptr, ins, msg, st),
                              confidence="medium", condition={"kind": "null", "value": ptr})
            for r in roots:
                if r[0] in ("alloc", "ap") and "F" in st.state(r):
                    ev = st.ev.get(r)
                    msg = "memory is used after it was freed" + where
                    steps = self.lifetime_steps(f, r, ev, ins, msg)
                    events = [ev[3]] if ev and len(ev) > 3 and ev[3] is not None else []
                    conf = "high" if st.state(r) == frozenset({"F"}) else "medium"
                    self.emit("FPX010", f, block, idx, ins, msg, steps, confidence=conf, events=events,
                              condition={"kind": "order"})
                    break
        if n in ("N", "M") or (n is None and isinstance(ptr, Var)):
            self.put_null(f, ptr, "D", st)  # dereferenced: assumed non-NULL from here on
            self.deref_loc[(f.name, ptr)] = ins.loc

    def null_steps(self, f: Function, ptr, ins, msg: str, st: MState) -> list:
        return [Step(*ins.loc, msg, f.name)]

    def lifetime_steps(self, f: Function, r, ev, ins, msg: str) -> list:
        steps = []
        if r[0] == "alloc":
            info = self.alloc_info.get(r[1])
            if info is not None:
                steps.append(Step(*info[0], f"allocated by {info[2]}()", info[1]))
        if ev is not None and ev[0] == "free":
            steps.append(Step(*ev[1], "freed here", ev[2]))
        steps.append(Step(*ins.loc, msg, f.name))
        return steps

    def free(self, f: Function, block, idx: int, ins, ptr, st: MState, callee: str | None = None,
             callee_loc: tuple | None = None, roots=None, null=None) -> None:
        n = self.null_of(f, ptr, st) if roots is None else null
        if n == "N":
            return
        roots = self.roots_of(f, ptr, st) if roots is None else roots
        single = len(roots) == 1
        where = f" inside {callee.split('@')[0]}() at line {callee_loc[1]}" if callee and callee_loc else ""
        for r in roots:
            if r[0] in ("stack", "global", "str"):
                if self.report:
                    name = str(getattr(r[1], "name", "object")).split("@")[0]
                    what = "a string literal" if r[0] == "str" else (
                        name if name.startswith("alloca()") else f"'{name}', which is not heap memory")
                    msg = f"free() is called on {what}{where}"
                    self.emit("FPX015", f, block, idx, ins, msg, [Step(*ins.loc, msg, f.name)],
                              confidence="high" if single else "medium", condition={"kind": "reach"})
                continue
            if r[0] not in ("alloc", "ap"):
                continue
            states = st.state(r)
            if "F" in states and self.report:
                ev = st.ev.get(r)
                msg = "memory is freed a second time" + where
                steps = self.lifetime_steps(f, r, ev, ins, msg)
                events = [ev[3]] if ev and len(ev) > 3 and ev[3] is not None else []
                self.emit("FPX011", f, block, idx, ins, msg, steps,
                          confidence="high" if states == frozenset({"F"}) else "medium", events=events,
                          condition={"kind": "order"})
            st.obj[r] = frozenset({"F"}) if single else states | {"F"}
            st.ev[r] = ("free", callee_loc or ins.loc, callee or f.name, (block.id, idx))

    def alloc(self, f: Function, block, idx: int, ins: Call, st: MState, states=frozenset({"A"}),
              null: str | None = "M", what: str | None = None) -> None:
        site = site_id(f, ins)
        r = ("alloc", site)
        st.obj[r] = states
        st.esc = st.esc - {r}
        st.ev[r] = ("alloc", ins.loc, f.name, (block.id, idx))
        self.alloc_info[site] = (ins.loc, f.name, what or ins.name, (block.id, idx))
        if ins.dst is not None:
            st.roots[ins.dst] = frozenset({r})
            if null is None:
                st.null.pop(ins.dst, None)
            else:
                st.null[ins.dst] = null

    def call(self, f: Function, block, idx: int, ins: Call, st: MState) -> None:
        name = ins.name
        targets = [n for n in self.pt.targets(ins) if n in self.p.functions]
        if name == "__fixpoint_struct_copy" and len(ins.args) >= 2:
            dcell, scell = f.deref_cell(ins.args[0]), f.deref_cell(ins.args[1])
            if dcell is not None and scell is not None:
                st.kill_extending(dcell)
                n = len(scell)
                for d in (st.croots, st.null):
                    for k in [k for k in d if isinstance(k, tuple) and k[:n] == scell]:
                        d[dcell + k[n:]] = d[k]
                st.alias[dcell] = scell
            return
        if name in ALLOCATORS:
            spec = ALLOCATORS[name]
            if spec.stack:  # alloca(): stack memory that must never be freed
                if ins.dst is not None:
                    st.roots[ins.dst] = frozenset({("stack", _AllocaObj(site_id(f, ins)))})
                    st.null[ins.dst] = "NN"
                return
            if name in ("realloc", "krealloc") and ins.args:
                self.escape(self.roots_of(f, ins.args[0], st), st)
            self.alloc(f, block, idx, ins, st, null="M" if spec.can_fail else "NN")
            if spec.managed:
                self.managed.add(site_id(f, ins))
            return
        if name in DEALLOCATORS:
            k = DEALLOCATORS[name]
            if k < len(ins.args):
                self.free(f, block, idx, ins, ins.args[k], st)
            return
        sums = [self.summaries[t] for t in targets if t in self.summaries]
        if sums:
            self.apply(f, block, idx, ins, st, sums, targets)
        else:
            for k in DEREFS.get(name, ()):
                if k < len(ins.args):
                    self.deref(f, block, idx, ins, ins.args[k], st)
            fmt = FORMAT_SINKS.get(name)
            if fmt is not None and name not in VA_LIST_FORMATS and fmt < len(ins.args):
                for k in string_conversions(literal_of(f, ins.args[fmt]), fmt + 1, len(ins.args)):
                    self.deref(f, block, idx, ins, ins.args[k], st)
            if name not in NO_ESCAPE and name not in PURE:
                for a in ins.args:
                    if self.is_ptr(a, st):
                        self.escape(self.roots_of(f, a, st), st)
            dst = ins.dst
            if dst is not None:
                if name in RETURNS_ARG and RETURNS_ARG[name] < len(ins.args):
                    a = ins.args[RETURNS_ARG[name]]
                    st.roots[dst] = self.roots_of(f, a, st)
                    self.put_null(f, dst, self.null_of(f, a, st), st)
                elif dst.ctype.kind == "ptr":
                    st.roots[dst] = frozenset({UNKNOWN_ROOT})
                    self.put_null(f, dst, "M" if name in MAYBE_NULL_RETURNS else None, st)
        if name not in PURE:
            self.kill_after_call(f, ins, st)

    def apply(self, f: Function, block, idx: int, ins: Call, st: MState, sums: list, targets: list) -> None:
        callee = targets[0] if len(targets) == 1 else "an indirect callee"
        frees = set(sums[0].frees)
        for s in sums[1:]:
            frees &= set(s.frees)
        for ap in sorted(frees, key=str):
            loc, fn = sums[0].frees[ap]
            roots, null = self.resolve(f, ins, ap, st)
            self.free(f, block, idx, ins, None, st, callee=callee, callee_loc=loc, roots=roots, null=null)
        for s in sums:
            for ap, (loc, _fn) in s.derefs.items():
                roots, null = self.resolve(f, ins, ap, st)
                self.deref_resolved(f, block, idx, ins, _Probe(roots, null), st, callee, loc,
                                    null_relevant=ap in s.nderefs)
            for ap in s.escapes:
                roots, _ = self.resolve(f, ins, ap, st)
                self.escape(roots, st)
        dst = ins.dst
        if dst is None:
            return
        s = sums[0]
        if len(sums) == 1 and s.returns_alloc:
            self.alloc(f, block, idx, ins, st, states=s.ret_states or frozenset({"A"}), null=s.ret_null,
                       what=f"{callee.split('@')[0]}")
        elif len(sums) == 1 and s.ret_ap is not None:
            roots, null = self.resolve(f, ins, s.ret_ap, st)
            st.roots[dst] = roots
            self.put_null(f, dst, null if null is not None else s.ret_null, st)
        elif dst.ctype.kind == "ptr":
            st.roots[dst] = frozenset({UNKNOWN_ROOT})
            self.put_null(f, dst, s.ret_null if len(sums) == 1 else None, st)

    def deref_resolved(self, f: Function, block, idx: int, ins, probe, st: MState, callee: str, loc,
                       null_relevant: bool = True) -> None:
        """A dereference that happens inside a callee, of a value resolved at this call site."""
        if self.collect:
            for r in probe.roots:
                if r[0] == "ap":
                    self.cur.derefs.setdefault(r[1], (loc, callee))
                    if null_relevant and probe.null != "NN":
                        self.cur.nderefs.setdefault(r[1], (loc, callee))
        if not self.report:
            return
        where = f" inside {callee.split('@')[0]}() at line {loc[1]}"
        if null_relevant and probe.null == "N":
            msg = "NULL is passed to a function that dereferences it" + where
            self.emit("FPX013", f, block, idx, ins, msg, [Step(*ins.loc, msg, f.name), Step(*loc, "dereferenced here",
                                                                                          callee)],
                      condition={"kind": "reach"})
        elif null_relevant and probe.null == "M" and any(r[0] == "alloc" for r in probe.roots):
            info = self.alloc_info.get(next(r[1] for r in probe.roots if r[0] == "alloc"))
            what = f"{info[2]}()" if info else "an allocation"
            msg = f"unchecked result of {what} is passed to a function that dereferences it" + where
            self.emit("FPX014", f, block, idx, ins, msg, [Step(*ins.loc, msg, f.name)], condition={"kind": "reach"})
        elif null_relevant and probe.null == "M":
            msg = "pointer that may be NULL is passed to a function that dereferences it" + where
            self.emit("FPX013", f, block, idx, ins, msg, [Step(*ins.loc, msg, f.name), Step(*loc, "dereferenced here",
                                                                                          callee)],
                      confidence="medium", condition={"kind": "reach"})
        for r in probe.roots:
            if r[0] in ("alloc", "ap") and "F" in st.state(r):
                ev = st.ev.get(r)
                msg = "freed memory is passed to a function that uses it" + where
                steps = self.lifetime_steps(f, r, ev, ins, msg)
                steps.append(Step(*loc, "used here", callee))
                events = [ev[3]] if ev and len(ev) > 3 and ev[3] is not None else []
                self.emit("FPX010", f, block, idx, ins, msg, steps, events=events, condition={"kind": "order"},
                          confidence="high" if st.state(r) == frozenset({"F"}) else "medium")
                break

    def kill_after_call(self, f: Function, ins: Call, st: MState) -> None:
        passed = set()
        for a in ins.args:
            if isinstance(a, Var):
                c = f.acell.get(a)
                if c is not None:
                    passed.add(c[0])
                for r in st.roots.get(a, ()):
                    if r[0] == "stack":
                        passed.add(r[1])
        for d in (st.croots, st.null):
            for k in [k for k in d if isinstance(k, tuple)]:
                root = k[0]
                if "*" in k or (isinstance(root, Var) and (root.kind == "global" or root in passed)):
                    del d[k]

    def on_return(self, f: Function, block, idx: int, ins: Return, st: MState) -> None:
        v = ins.value
        roots = self.roots_of(f, v, st) if self.is_ptr(v, st) else frozenset()
        null = None
        if isinstance(v, Const) and v.value == 0 and f.ret.kind == "ptr":
            null = "N"
        elif isinstance(v, Var) and roots:
            null = self.null_of(f, v, st)
        st.esc = st.esc | frozenset(r for r in roots if r[0] in ("alloc", "ap"))
        if self.collect:
            self.ret_states.append(st.copy())
            self.ret_info.append((frozenset(r for r in roots if r[0] in ("alloc", "ap")), null,
                                  {r: st.state(r) for r in roots if r[0] == "alloc"}))
        if not self.report:
            return
        for r, states in st.obj.items():
            if r[0] != "alloc" or "A" not in states or r in st.esc or r[1] in self.managed:
                continue
            info = self.alloc_info.get(r[1])
            what = f"{info[2]}()" if info else "an allocation"
            aloc = info[0] if info else ins.loc
            msg = f"memory allocated by {what} at line {aloc[1]} is not freed on this path"
            steps = [Step(*aloc, f"allocated by {what}", info[1] if info else f.name),
                     Step(*ins.loc, "returns without freeing it", f.name)]
            self.emit("FPX012", f, block, idx, ins, msg, steps, key=("FPX012", f.name, r),
                      events=[info[3]] if info and info[3] and info[1] == f.name else [],
                      condition={"kind": "leak", "site": r[1]})

    def emit(self, rule: str, f: Function, block, idx: int, ins, msg: str, steps: list, confidence: str = "high",
             events=(), condition: dict | None = None, key=None) -> None:
        key = key or (rule, ins.loc)
        if key in self.reported:
            return
        self.reported.add(key)
        self.findings.append(Finding(rule, msg, ins.loc[0], ins.loc[1], ins.loc[2], f.name, steps=steps,
                                     confidence=confidence, sink=(block.id, idx), events=list(events),
                                     condition=condition))


class _Probe:
    __slots__ = ("roots", "null")

    def __init__(self, roots, null):
        self.roots = roots
        self.null = null


class _AllocaObj:
    """Stands in for a Var in ("stack", ...) roots of alloca() memory."""

    __slots__ = ("name",)

    def __init__(self, site: str):
        self.name = f"alloca() memory ({site.split(':', 1)[-1]})"

    def __eq__(self, other):
        return isinstance(other, _AllocaObj) and other.name == self.name

    def __hash__(self):
        return hash(self.name)
