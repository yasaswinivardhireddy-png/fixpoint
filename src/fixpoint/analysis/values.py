"""Interval + taint analysis for integers and buffer contents, with sink checks.

Every integer value gets an abstract value ``AV``: an interval and the set of attacker-controlled sources it
derives from. Bound checks on branch edges narrow intervals (including back through ``(size_t)`` casts of signed
values), so a sink is reported only when the value can exceed what the destination holds. Buffer contents are
tracked per access path ("cell") flow-sensitively and per points-to object flow-insensitively.

The analysis is interprocedural and context-insensitive: argument values flow into callee parameters, return
values flow back to callers, and memory is global; functions are re-analyzed until nothing changes.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace

from ..findings import Finding, Step
from ..ir import (
    AddrOf,
    Assign,
    BinOp,
    Branch,
    Call,
    Const,
    CType,
    FieldAddr,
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
    COMMAND_SINKS,
    CONTENT_COPY,
    CONTENT_TO_OUT,
    CONTENT_TO_RET,
    COPY_SINKS,
    FORMAT_SINKS,
    OPS_ENTRY,
    OPS_LABELS,
    PRINT_TO_BUFFER,
    PURE,
    RETURNS_ARG,
    SOURCES,
    STRING_COPY_SINKS,
    STRNCAT_SINKS,
    EntryPoint,
    record_basename,
)
from .dataflow import sccs, solve
from .pointsto import Obj, PointsTo, site_id

CMP = {"<", ">", "<=", ">=", "==", "!="}
NEG = {"<": ">=", ">=": "<", ">": "<=", "<=": ">", "==": "!=", "!=": "=="}
FLIP = {"<": ">", ">": "<", "<=": ">=", ">=": "<=", "==": "==", "!=": "!="}
SMALL = 1 << 20  # intervals below this come from program constants, not from type ranges
MAX_ROUNDS = 25
CHECKED_MUL = {"calloc", "kcalloc", "kmalloc_array", "kvcalloc", "kvmalloc_array", "reallocarray", "devm_kcalloc"}
STOPS_AT_NUL = {"strncpy", "wcsncpy", "strlcpy", "strscpy"}


@dataclass(frozen=True)
class AV:
    lo: int | None  # None = -infinity
    hi: int | None  # None = +infinity
    taint: frozenset = frozenset()
    signlost: bool = False  # an upper bound was lost because a negative value converts to a huge unsigned one
    sym: bool = False  # compared against a non-constant bound (treated as validated)

    @property
    def exact(self) -> bool:
        return self.lo is not None and self.lo == self.hi


EMPTY = AV(1, 0)
UNKNOWN = AV(None, None)


def top(t: CType | None, taint: frozenset = frozenset()) -> AV:
    if t is not None and t.kind == "int" and t.bits:
        return AV(t.min_value(), t.max_value(), taint)
    return AV(None, None, taint)


def is_empty(a: AV) -> bool:
    return a.lo is not None and a.hi is not None and a.lo > a.hi


def _min(a, b):
    return None if a is None or b is None else min(a, b)


def _max(a, b):
    return None if a is None or b is None else max(a, b)


def join(a: AV | None, b: AV | None) -> AV | None:
    if a is None or is_empty(a):
        return b
    if b is None or is_empty(b) or a == b:
        return a
    taint = a.taint | b.taint
    return AV(_min(a.lo, b.lo), _max(a.hi, b.hi), taint,
              signlost=(a.signlost and bool(a.taint)) or (b.signlost and bool(b.taint)),
              sym=bool(taint) and (a.sym or not a.taint) and (b.sym or not b.taint))


def widen(old: AV | None, new: AV | None) -> AV | None:
    if old is None or new is None or is_empty(old) or is_empty(new):
        return join(old, new)
    lo = old.lo if (old.lo is not None and new.lo is not None and new.lo >= old.lo) else None
    hi = old.hi if (old.hi is not None and new.hi is not None and new.hi <= old.hi) else None
    return replace(new, lo=lo, hi=hi)


def meet(a: AV, lo: int | None, hi: int | None) -> AV:
    nlo = a.lo if lo is None else (lo if a.lo is None else max(a.lo, lo))
    nhi = a.hi if hi is None else (hi if a.hi is None else min(a.hi, hi))
    if nlo is not None and nhi is not None and nlo > nhi:
        return EMPTY
    return replace(a, lo=nlo, hi=nhi)


def fit(a: AV, t: CType | None) -> AV:
    """Clamps to the type's range; a value that may not fit wraps, so the result is the whole range."""
    if t is None or t.kind != "int" or not t.bits:
        return a
    tmin, tmax = t.min_value(), t.max_value()
    if a.lo is not None and a.hi is not None and a.lo >= tmin and a.hi <= tmax:
        return a
    return AV(tmin, tmax, a.taint, a.signlost, a.sym)


def convert(a: AV, frm: CType | None, to: CType | None) -> AV:
    if to is None or to.kind != "int" or not to.bits:
        return a
    tmin, tmax = to.min_value(), to.max_value()
    if a.lo is not None and a.hi is not None and a.lo >= tmin and a.hi <= tmax:
        return a
    if not to.signed and (a.lo is None or a.lo < 0):
        lost = bool(a.taint) and a.hi is not None and frm is not None and frm.signed and a.hi < frm.max_value()
        return AV(0, tmax, a.taint, signlost=a.signlost or lost, sym=a.sym)
    if a.lo is not None and a.lo >= tmin and to.signed is False and a.hi is not None and a.hi > tmax:
        return AV(0, tmax, a.taint, a.signlost, a.sym)
    return AV(tmin, tmax, a.taint, a.signlost, a.sym)


def arith(op: str, a: AV, b: AV, t: CType | None) -> AV:
    taint = a.taint | b.taint
    sym = bool(taint) and (a.sym or not a.taint) and (b.sym or not b.taint)
    flags = {"signlost": a.signlost or b.signlost, "sym": sym}
    lo = hi = None
    if op == "+":
        lo = None if a.lo is None or b.lo is None else a.lo + b.lo
        hi = None if a.hi is None or b.hi is None else a.hi + b.hi
    elif op == "-":
        lo = None if a.lo is None or b.hi is None else a.lo - b.hi
        hi = None if a.hi is None or b.lo is None else a.hi - b.lo
    elif op == "*":
        if None not in (a.lo, a.hi, b.lo, b.hi):
            prods = [a.lo * b.lo, a.lo * b.hi, a.hi * b.lo, a.hi * b.hi]
            lo, hi = min(prods), max(prods)
        elif a.lo is not None and b.lo is not None and a.lo >= 0 and b.lo >= 0:
            lo = a.lo * b.lo
    elif op in ("/", "%") and b.exact and b.lo:
        c = b.lo
        if op == "/":
            if a.lo is not None and a.hi is not None:
                vals = [int(a.lo / c), int(a.hi / c)]
                lo, hi = min(vals), max(vals)
            elif a.lo is not None and a.lo >= 0 and c > 0:
                lo = 0
        else:
            m = abs(c) - 1
            lo, hi = (0, m) if a.lo is not None and a.lo >= 0 else (-m, m)
            if a.lo is not None and a.lo >= 0 and a.hi is not None:
                hi = min(hi, a.hi)
    elif op == "&":
        cands = [x.hi for x in (a, b) if x.lo is not None and x.lo >= 0 and x.hi is not None]
        if cands:
            lo, hi = 0, min(cands)
    elif op == ">>" and b.exact and b.lo is not None and 0 <= b.lo < 128:
        if a.lo is not None and a.lo >= 0:
            lo = a.lo >> b.lo
            hi = None if a.hi is None else a.hi >> b.lo
    elif op == "<<" and b.exact and b.lo is not None and 0 <= b.lo < 64:
        if a.lo is not None and a.lo >= 0:
            lo = a.lo << b.lo
            hi = None if a.hi is None else a.hi << b.lo
    elif op in ("|", "^"):
        if a.lo is not None and a.lo >= 0 and b.lo is not None and b.lo >= 0 and a.hi is not None and b.hi is not None:
            lo, hi = 0, (1 << max(a.hi, b.hi).bit_length()) - 1
    elif op in CMP:
        if a.exact and b.exact:
            r = {"<": a.lo < b.lo, ">": a.lo > b.lo, "<=": a.lo <= b.lo, ">=": a.lo >= b.lo,
                 "==": a.lo == b.lo, "!=": a.lo != b.lo}[op]
            return AV(int(r), int(r))
        return AV(0, 1)
    return fit(AV(lo, hi, taint, **flags), t)


@dataclass
class SourceInfo:
    id: int
    label: str
    loc: tuple
    function: str


class VState:
    __slots__ = ("regs", "cells")

    def __init__(self, regs=None, cells=None):
        self.regs: dict = regs if regs is not None else {}
        self.cells: dict = cells if cells is not None else {}

    def copy(self) -> VState:
        return VState(dict(self.regs), dict(self.cells))

    def __eq__(self, other) -> bool:
        return isinstance(other, VState) and self.regs == other.regs and self.cells == other.cells

    def kill_root(self, var) -> None:
        for k in [k for k in self.cells if k[0] is var and len(k) > 1]:
            del self.cells[k]

    def kill_extending(self, cell) -> None:
        n = len(cell)
        for k in [k for k in self.cells if len(k) > n and k[:n] == cell]:
            del self.cells[k]


def _merge(a: dict, b: dict, fn) -> dict:
    out = {}
    for k in a.keys() | b.keys():
        x, y = a.get(k), b.get(k)
        if x is None or y is None:
            v = x if y is None else y
            if v.taint:  # unknown on the other path: keep the taint, forget the bounds
                out[k] = AV(None, None, v.taint, v.signlost, v.sym)
        else:
            out[k] = fn(x, y)
    return out


def discover_entries(program: Program, pt: PointsTo, configured: list[EntryPoint]) -> list[EntryPoint]:
    """Configured entry points, kernel callbacks registered in ops structs, and main()'s argv."""
    out = list(configured)
    for v in program.globals.values():
        if v.ctype.kind != "struct":
            continue
        rec = record_basename(v.ctype.name)
        for (sname, fld), params in OPS_ENTRY.items():
            if sname != rec:
                continue
            for o in pt.pts.get(Obj("var", v, (fld,)), ()):
                if o.kind == "func" and o.key in program.functions:
                    out.append(EntryPoint(o.key, dict(params), OPS_LABELS.get(fld, f"{sname}.{fld}() input")))
    main = program.functions.get("main")
    if main is not None and len(main.params) >= 2:
        out.append(EntryPoint("main", {1: "argv"}, "command-line argument"))
    return out


def attach_entries(program: Program, pt: PointsTo, entries: list[EntryPoint]) -> None:
    """Gives tainted pointer parameters of entry points an object to point to, then re-solves points-to."""
    for e in entries:
        f = program.functions.get(e.function)
        if f is None:
            continue
        for i, kind in e.params.items():
            if i >= len(f.params) or kind not in ("content", "argv"):
                continue
            o = Obj("entry", (f.name, i))
            pt.add(f.params[i], {o})
            if kind == "argv":
                pt.add(o, {Obj("entry", (f.name, "argv"))})
    pt.solve()


MODELED = (set(SOURCES) | set(CONTENT_COPY) | set(PRINT_TO_BUFFER) | CONTENT_TO_RET | set(CONTENT_TO_OUT) |
           set(ALLOCATORS) | PURE | {"memset", "__builtin_memset", "free", "kfree", "vfree", "kvfree"})


class ValueAnalysis:
    def __init__(self, program: Program, pt: PointsTo, entries: list[EntryPoint] | None = None):
        self.p = program
        self.pt = pt
        self.mem: dict = {}
        self.clen: dict = {}
        self.param_in: dict = {}
        self.ret_out: dict = {}
        self.updates: dict = {}
        self.sources: list[SourceInfo] = []
        self.source_ids: dict = {}
        self.entry_taint: dict = {}
        self.findings: list[Finding] = []
        self.reported: set = set()
        self.dead_edges: dict = {}
        self.pcell_in: dict = {}
        self.callsites: dict = {}
        for ins, names in pt.callees.items():
            for n in names:
                self.callsites.setdefault(n, set()).add(id(ins))
        self.entry_functions = {e.function for e in entries or []}
        self.effects = False
        self.report = False
        self.changed: set = set()
        self.graph = pt.callgraph()
        self.callers: dict = {}
        for a, bs in self.graph.items():
            for b in bs:
                self.callers.setdefault(b, set()).add(a)
        self.callsite: dict = {}
        for ins, names in pt.callees.items():
            owner = pt.owner.get(ins)
            if owner is not None:
                for n in names:
                    self.callsite.setdefault((owner.name, n), ins.loc)
        for v, value in program.ginit.items():
            self.mem[Obj("var", v)] = AV(value, value)
        for e in entries or []:
            self._entry(e)

    # ------------------------------------------------------------------ setup
    def new_source(self, key, label: str, loc: tuple, function: str) -> int:
        sid = self.source_ids.get(key)
        if sid is None:
            sid = len(self.sources)
            self.sources.append(SourceInfo(sid, label, loc, function))
            self.source_ids[key] = sid
        return sid

    def _entry(self, e: EntryPoint) -> None:
        f = self.p.functions.get(e.function)
        if f is None:
            return
        for i, kind in e.params.items():
            if i >= len(f.params):
                continue
            p = f.params[i]
            sid = self.new_source(("entry", f.name, i), f"{e.label} ({p.name.removesuffix('.in')})",
                                  p.loc if p.loc[1] else (f.file, f.line, 1), f.name)
            if kind == "value":
                self.entry_taint[(f.name, i)] = top(p.ctype, frozenset({sid}))
            elif kind == "content":
                self.mem[Obj("entry", (f.name, i))] = AV(None, None, frozenset({sid}))
            elif kind == "argv":
                self.mem[Obj("entry", (f.name, "argv"))] = AV(None, None, frozenset({sid}))

    # ------------------------------------------------------------------ driver
    def order(self) -> list[Function]:
        names = list(self.p.functions)
        comps = sccs(names, lambda n: [m for m in self.graph.get(n, ()) if m in self.p.functions])
        ordered = [n for comp in reversed(comps) for n in comp]
        out = [self.p.init] if self.p.init is not None else []
        return out + [self.p.functions[n] for n in ordered]

    def run(self) -> list[Finding]:
        order = self.order()
        dirty = {f.name for f in order}
        for _ in range(MAX_ROUNDS):
            if not dirty:
                break
            for f in order:
                if f.name not in dirty:
                    continue
                dirty.discard(f.name)
                self.changed = set()
                self.analyze(f, effects=True)
                for ch in self.changed:
                    if ch == "mem":
                        dirty.update(x.name for x in order)
                    elif ch[0] == "param":
                        dirty.add(ch[1])
                    elif ch[0] == "ret":
                        dirty.update(self.callers.get(ch[1], ()))
        self.findings, self.reported = [], set()
        for f in order:
            self.analyze(f, report=True)
        return self.findings

    def analyze(self, f: Function, effects: bool = False, report: bool = False) -> None:
        states = solve(f, self)
        if not (effects or report):
            return
        self.effects, self.report = effects, report
        dead = set()
        try:
            for bid in sorted(states):
                out = self.transfer(f, f.blocks[bid], states[bid])
                if report:
                    for s in f.blocks[bid].succs:
                        if self.edge(f, f.blocks[bid], s, out) is None:
                            dead.add((bid, s))
        finally:
            self.effects = self.report = False
        if report:
            unreachable = {b.id for b in f.blocks} - set(states)
            self.dead_edges[f.name] = dead | {(b, s) for b in unreachable for s in f.blocks[b].succs}

    def constant_globals(self) -> dict:
        """Scalar globals whose value is the same constant everywhere (e.g. never-written static flags)."""
        out = {}
        for o, v in self.mem.items():
            if o.kind == "var" and not o.path and o.key.kind == "global" and v.exact and not v.taint:
                out[o.key] = v.lo
        return out

    def _update(self, table: dict, key, value: AV, tag) -> None:
        old = table.get(key)
        new = join(old, value)
        if new == old:
            return
        n = self.updates.get((id(table), key), 0) + 1
        self.updates[(id(table), key)] = n
        if n > 6 and old is not None:
            new = widen(old, new)
            if new == old:
                return
        table[key] = new
        self.changed.add(tag)

    def mem_join(self, o: Obj, v: AV) -> None:
        self._update(self.mem, o, v, "mem")

    def clen_join(self, o: Obj, bounds: tuple) -> None:
        old = self.clen.get(o)
        new = bounds if old is None else (min(old[0], bounds[0]), max(old[1], bounds[1]))
        if new != old:
            self.clen[o] = new
            self.changed.add("mem")

    # ------------------------------------------------------------------ dataflow protocol
    def entry(self, f: Function) -> VState:
        st = VState()
        for p in f.params:
            if p.ctype.is_int or p.ctype.is_ptr:
                st.regs[p] = self.param_value(f, p)
            if p.ctype.is_ptr:
                for suffix, av in self.pointee_facts(f.name, p.index).items():
                    st.cells[(p, "*") + suffix] = av
        return st

    def pointee_facts(self, fname: str, i: int) -> dict:
        """Facts about *param that hold at every call site (values passed by pointer)."""
        calls = self.pcell_in.get((fname, i))
        if not calls or len(calls) < len(self.callsites.get(fname, ())) or fname in self.entry_functions:
            return {}
        common = None
        for facts in calls.values():
            common = dict(facts) if common is None else {k: join(v, facts[k]) for k, v in common.items()
                                                          if k in facts}
        return common or {}

    def record_pointee_facts(self, f: Function, ins: Call, g: Function, st: VState) -> None:
        for i, a in enumerate(ins.args):
            if i >= len(g.params) or not g.params[i].ctype.is_ptr:
                continue
            base = f.deref_cell(a)
            facts = {}
            if base is not None:
                n = len(base)
                for k, v in st.cells.items():
                    if k[:n] == base and len(k) - n <= 3:
                        facts[k[n:]] = v
            slot = self.pcell_in.setdefault((g.name, i), {})
            old = slot.get(id(ins))
            new = facts if old is None else {k: join(v, facts[k]) for k, v in old.items() if k in facts}
            if new != old:
                slot[id(ins)] = new
                self.changed.add(("param", g.name))

    def join(self, a: VState, b: VState) -> VState:
        return VState(_merge(a.regs, b.regs, join), _merge(a.cells, b.cells, join))

    def widen(self, old: VState, new: VState) -> VState:
        return VState(_merge(old.regs, new.regs, widen), _merge(old.cells, new.cells, widen))

    def equal(self, a: VState, b: VState) -> bool:
        return a == b

    def transfer(self, f: Function, block, st: VState) -> VState:
        st = st.copy()
        for idx, ins in enumerate(block.instrs):
            self.step(f, block, idx, ins, st)
        t = block.term
        if isinstance(t, Return) and t.value is not None and (f.ret.is_int or f.ret.is_ptr) and self.effects:
            v = self.val(f, t.value, st) if f.ret.is_ptr else convert(self.val(f, t.value, st),
                                                                      self.typeof(t.value), f.ret)
            self._update(self.ret_out, f.name, v, ("ret", f.name))
        return st

    def edge(self, f: Function, block, succ: int, st: VState):
        t = block.term
        if not isinstance(t, Branch) or t.t == t.f:
            return st
        return self.refine(f, t.cond, succ == t.t, st)

    # ------------------------------------------------------------------ values
    def typeof(self, op) -> CType | None:
        return op.ctype if isinstance(op, (Var, Const)) else None

    def param_value(self, f: Function, p: Var) -> AV:
        key = (f.name, p.index)
        v = join(self.param_in.get(key), self.entry_taint.get(key))
        return v if v is not None else top(p.ctype)

    def val(self, f: Function, op, st: VState) -> AV:
        if isinstance(op, Const):
            return EMPTY if op.ctype.is_ptr else AV(op.value, op.value)  # NULL carries no offset
        if isinstance(op, Var):
            v = st.regs.get(op)
            if v is not None:
                return v
            if op.kind == "param":
                return self.param_value(f, op)
            return top(op.ctype)
        return UNKNOWN

    def mem_get(self, o: Obj) -> AV | None:
        acc = self.mem.get(o)
        for k in range(len(o.path)):
            outer = self.mem.get(Obj(o.kind, o.key, o.path[:k]))
            if outer is not None and outer.taint:
                acc = join(acc, AV(None, None, outer.taint))
        return acc

    def mem_value(self, addr) -> AV | None:
        objs = self.pt.of(addr)
        if not objs:
            return None
        acc = None
        for o in objs:
            v = self.mem_get(o)
            acc = join(acc, v if v is not None else UNKNOWN)
        return acc

    def content(self, f: Function, ptr, st: VState) -> AV | None:
        cell = f.deref_cell(ptr)
        if cell is not None and cell in st.cells:
            return st.cells[cell]
        return self.mem_value(ptr)

    def set_content(self, f: Function, ptr, v: AV, st: VState) -> None:
        cell = f.deref_cell(ptr)
        if cell is not None:
            st.cells[cell] = v
            st.kill_extending(cell)
        if self.effects:
            for o in self.pt.of(ptr):
                if o.kind != "func":
                    self.mem_join(o, v)

    def strlen_bounds(self, ptr) -> tuple | None:
        objs = self.pt.of(ptr)
        if not objs:
            return None
        lo = hi = None
        for o in objs:
            if o.kind == "str":
                n = o.key.ctype.count
                bounds = (n - 1, n - 1) if n else None
            else:
                bounds = self.clen.get(o)
            if bounds is None:
                return None
            lo = bounds[0] if lo is None else min(lo, bounds[0])
            hi = bounds[1] if hi is None else max(hi, bounds[1])
        return (lo, hi)

    # ------------------------------------------------------------------ refinement
    def refine(self, f: Function, cond, truth: bool, st: VState, depth: int = 0):
        if isinstance(cond, Const):
            return st if bool(cond.value) == truth else None
        if not isinstance(cond, Var) or depth > 6:
            return st
        d = f.defs.get(cond) if cond.kind == "temp" else None
        if isinstance(d, UnOp) and d.op == "!":
            return self.refine(f, d.a, not truth, st, depth + 1)
        if isinstance(d, BinOp) and d.op in CMP:
            return self.refine_cmp(f, d.a, d.op if truth else NEG[d.op], d.b, st)
        if isinstance(d, Assign) and cond in f.conv:
            return self.refine(f, d.src, truth, st, depth + 1)
        if cond.ctype.is_int:
            return self.refine_cmp(f, cond, "!=" if truth else "==", Const(0, cond.ctype), st)
        return st

    def refine_cmp(self, f: Function, a, op: str, b, st: VState):
        for x in (a, b):
            t = self.typeof(x)
            if t is not None and t.is_ptr:
                return st  # pointer comparisons say nothing about offsets (NULL is not offset 0)
        A, B = self.val(f, a, st), self.val(f, b, st)
        na, nb = A, B
        if op == "<":
            na = meet(A, None, None if B.hi is None else B.hi - 1)
            nb = meet(B, None if A.lo is None else A.lo + 1, None)
        elif op == "<=":
            na, nb = meet(A, None, B.hi), meet(B, A.lo, None)
        elif op == ">":
            na = meet(A, None if B.lo is None else B.lo + 1, None)
            nb = meet(B, None, None if A.hi is None else A.hi - 1)
        elif op == ">=":
            na, nb = meet(A, B.lo, None), meet(B, None, A.hi)
        elif op == "==":
            na, nb = meet(A, B.lo, B.hi), meet(B, A.lo, A.hi)
        elif op == "!=":
            if A.exact and B.exact and A.lo == B.lo:
                return None
            if B.exact:
                na = _punch(A, B.lo)
            if A.exact:
                nb = _punch(B, A.lo)
        if is_empty(na) or is_empty(nb):
            return None
        if A.taint and not B.exact and op in ("<", "<=", "==") and na.hi != A.hi:
            na = replace(na, sym=True)
        if B.taint and not A.exact and op in (">", ">=", "==") and nb.hi != B.hi:
            nb = replace(nb, sym=True)
        if na == A and nb == B:
            return st
        st = st.copy()
        self.assign(f, a, na, st)
        self.assign(f, b, nb, st)
        return st

    def assign(self, f: Function, x, av: AV, st: VState, depth: int = 0) -> None:
        if not isinstance(x, Var) or not x.ctype.is_int or depth > 6:
            return
        st.regs[x] = av
        src = f.conv.get(x)
        if src is not None:
            frm, to = self.typeof(src), x.ctype
            if frm is not None and frm.is_int:
                cur = self.val(f, src, st)
                back = None
                if frm.signed and not to.signed:
                    if av.hi is not None and av.hi <= frm.max_value():
                        back = meet(cur, max(av.lo or 0, 0), av.hi)
                elif to.bits >= frm.bits and (to.signed == frm.signed or not frm.signed):
                    back = meet(cur, av.lo, av.hi)
                if back is not None and not is_empty(back):
                    self.assign(f, src, replace(back, sym=av.sym or back.sym), st, depth + 1)
            return
        if x.kind == "temp":
            cell = f.vcell.get(x)
            if cell is not None and not (len(cell) == 1 and isinstance(cell[0], Var) and not cell[0].mem):
                st.cells[cell] = av

    # ------------------------------------------------------------------ transfer
    def step(self, f: Function, block, idx: int, ins, st: VState) -> None:
        if isinstance(ins, Assign):
            d = ins.dst
            if d.ctype.is_int:
                if self.typeof(ins.src) is not None and self.typeof(ins.src).is_ptr:
                    st.regs[d] = top(d.ctype)
                else:
                    st.regs[d] = convert(self.val(f, ins.src, st), self.typeof(ins.src), d.ctype)
            elif d.ctype.is_ptr:
                if isinstance(ins.src, Const):
                    st.regs[d] = EMPTY
                else:
                    st.regs[d] = self.val(f, ins.src, st) if isinstance(ins.src, Var) and ins.src.ctype.is_ptr \
                        else UNKNOWN
            if d.kind != "temp":
                st.kill_root(d)
        elif isinstance(ins, BinOp):
            d = ins.dst
            ta, tb = self.typeof(ins.a), self.typeof(ins.b)
            a_ptr = ta is not None and ta.is_ptr
            b_ptr = tb is not None and tb.is_ptr
            if d.ctype.is_ptr and ins.op in ("+", "-") and (a_ptr or b_ptr) and not (a_ptr and b_ptr):
                p, n = (ins.a, ins.b) if a_ptr else (ins.b, ins.a)
                es = AV(pointee_size(d.ctype), pointee_size(d.ctype))
                base = self.val(f, p, st)
                if is_empty(base):
                    st.regs[d] = EMPTY
                else:
                    st.regs[d] = arith(ins.op, base, arith("*", self.val(f, n, st), es, None), None)
            elif d.ctype.is_int:
                if a_ptr or b_ptr:
                    st.regs[d] = AV(0, 1) if ins.op in CMP else top(d.ctype)
                else:
                    st.regs[d] = arith(ins.op, self.val(f, ins.a, st), self.val(f, ins.b, st), d.ctype)
        elif isinstance(ins, UnOp):
            if ins.dst.ctype.is_int:
                a = self.val(f, ins.a, st)
                if ins.op == "-":
                    r = AV(None if a.hi is None else -a.hi, None if a.lo is None else -a.lo, a.taint)
                elif ins.op == "~":
                    r = AV(None if a.hi is None else -a.hi - 1, None if a.lo is None else -a.lo - 1, a.taint)
                else:
                    r = AV(int(a.lo == 0), int(a.lo == 0)) if a.exact else AV(0, 1)
                st.regs[ins.dst] = fit(r, ins.dst.ctype)
        elif isinstance(ins, (AddrOf, FieldAddr)):
            st.regs[ins.dst] = AV(0, 0)
        elif isinstance(ins, Load):
            if ins.dst.ctype.is_int:
                v = st.cells.get(ins.cell) if ins.cell is not None else None
                if v is None:
                    v = self.mem_value(ins.addr)
                st.regs[ins.dst] = fit(v, ins.dst.ctype) if v is not None else top(ins.dst.ctype)
            elif ins.dst.ctype.is_ptr:
                v = st.cells.get(ins.cell) if ins.cell is not None else None
                st.regs[ins.dst] = v if v is not None and not v.taint else UNKNOWN
        elif isinstance(ins, Store):
            t = self.typeof(ins.src)
            if t is not None and t.is_int:
                v = self.val(f, ins.src, st)
                if ins.cell is not None:
                    if isinstance(f.defs.get(ins.addr), IndexAddr):  # one element of a collapsed array: weak
                        old = st.cells.get(ins.cell)
                        old = old if old is not None else self.mem_value(ins.addr)
                        st.cells[ins.cell] = join(old, v) if old is not None else UNKNOWN
                    else:
                        st.cells[ins.cell] = v
                    st.kill_extending(ins.cell)
                if self.effects:
                    for o in self.pt.of(ins.addr):
                        if o.kind != "func":
                            self.mem_join(o, v)
            elif ins.cell is not None:
                st.kill_extending(ins.cell)
                if t is not None and t.is_ptr and isinstance(ins.src, Var) and \
                        not isinstance(f.defs.get(ins.addr), IndexAddr):
                    st.cells[ins.cell] = self.val(f, ins.src, st)  # pointer offset, flow-sensitive only
                else:
                    st.cells.pop(ins.cell, None)
        elif isinstance(ins, IndexAddr):
            if self.report:
                self.check_index(f, block, idx, ins, st)
            es = pointee_size(ins.dst.ctype)
            delta = arith("*", self.val(f, ins.index, st), AV(es, es), None)
            base = self.val(f, ins.base, st) if isinstance(ins.base, Var) else UNKNOWN
            st.regs[ins.dst] = EMPTY if is_empty(base) else arith("+", base, delta, None)
        elif isinstance(ins, Call):
            self.call(f, block, idx, ins, st)
        elif isinstance(ins, Havoc):
            if ins.dst.ctype.is_int:
                st.regs[ins.dst] = top(ins.dst.ctype)
            elif ins.dst.ctype.is_ptr:
                st.regs[ins.dst] = UNKNOWN

    def call(self, f: Function, block, idx: int, ins: Call, st: VState) -> None:
        name, args, dst = ins.name, ins.args, ins.dst
        if self.report:
            self.check_call(f, block, idx, ins, st)
        targets = [self.p.functions[n] for n in self.pt.targets(ins) if n in self.p.functions]
        if self.effects:
            for g in targets:
                self.record_pointee_facts(f, ins, g, st)  # before the call clobbers the caller's memory facts
        if targets or name not in MODELED:
            self.kill_after_call(f, ins, st)
            if self.effects and not targets:
                for a in args:
                    for o in self.pt.of(a):
                        if o in self.mem and o.kind == "var" and o.key.kind == "global":
                            self.mem_join(o, UNKNOWN)
        result = None
        src = SOURCES.get(name)
        if src is not None:
            sid = self.new_source(("call", f.name, ins.loc), src.label, ins.loc, f.name)
            tv = AV(None, None, frozenset({sid}))
            idxs = list(src.content) + (list(range(src.content_from, len(args))) if src.content_from is not None
                                        else [])
            for i in idxs:
                if i < len(args):
                    self.set_content(f, args[i], tv, st)
            if src.ret:
                result = tv
            if src.ret_content and dst is not None:
                if self.effects:
                    self.mem_join(Obj("heap", site_id(f, ins)), tv)
                cell = f.deref_cell(dst)
                if cell is not None:
                    st.cells[cell] = tv
        if name in CONTENT_TO_RET and args:
            c = self.content(f, args[0], st)
            taint = c.taint if c is not None else frozenset()
            if name in ("strlen", "strnlen", "wcslen"):
                bounds = self.strlen_bounds(args[0])
                result = AV(bounds[0], bounds[1], taint) if bounds else AV(0, None, taint)
            else:
                result = AV(None, None, taint)
        if name in CONTENT_TO_OUT and args:
            c = self.content(f, args[0], st)
            k = CONTENT_TO_OUT[name]
            if k < len(args):
                self.set_content(f, args[k], AV(None, None, c.taint if c is not None else frozenset()), st)
            result = AV(-34, 0)
        if name in CONTENT_COPY:
            d, s = CONTENT_COPY[name]
            if max(d, s) < len(args):
                c = self.content(f, args[s], st)
                self.set_content(f, args[d], c if c is not None else UNKNOWN, st)
                self.copy_fields(f, args[d], args[s], st)
                if self.effects and name not in ("memcpy", "memmove", "__builtin_memcpy", "__memcpy",
                                                 "__fixpoint_struct_copy"):
                    bounds = self.strlen_bounds(args[s])
                    if bounds is not None:
                        for o in self.pt.of(args[d]):
                            self.clen_join(o, bounds)
        if name in PRINT_TO_BUFFER:
            out, first = PRINT_TO_BUFFER[name]
            taint = frozenset()
            for k in range(max(first - 1, 0), len(args)):
                taint |= self.val(f, args[k], st).taint
                c = self.content(f, args[k], st)
                if c is not None:
                    taint |= c.taint
            if out < len(args):
                self.set_content(f, args[out], AV(None, None, taint), st)
        if name in ("memset", "__builtin_memset", "wmemset") and len(args) >= 3:
            cval, n = self.val(f, args[1], st), self.val(f, args[2], st)
            self.set_content(f, args[0], AV(cval.lo, cval.hi) if cval.exact else UNKNOWN, st)
            if self.effects and cval.exact and cval.lo != 0 and n.exact:
                for o in self.pt.of(args[0]):
                    self.clen_join(o, (n.lo, n.lo))
        for g in targets:
            if self.effects:
                for i, a in enumerate(args):
                    if i < len(g.params) and (g.params[i].ctype.is_int or g.params[i].ctype.is_ptr):
                        pv = g.params[i].ctype
                        v = self.val(f, a, st) if pv.is_ptr else convert(self.val(f, a, st), self.typeof(a), pv)
                        self._update(self.param_in, (g.name, i), v, ("param", g.name))
            if dst is not None and (dst.ctype.is_int or dst.ctype.is_ptr):
                r = self.ret_out.get(g.name)
                result = join(result, r if r is not None else top(dst.ctype))
        if dst is not None and dst.ctype.is_ptr:
            if name in ALLOCATORS:
                result = AV(0, 0)
            elif name in RETURNS_ARG and RETURNS_ARG[name] < len(args):
                result = self.val(f, args[RETURNS_ARG[name]], st)
            elif not targets:
                result = None
            st.regs[dst] = result if result is not None and not result.taint else UNKNOWN
        elif dst is not None and dst.ctype.is_int:
            st.regs[dst] = fit(result, dst.ctype) if result is not None else top(dst.ctype)

    def copy_fields(self, f: Function, dst, src, st: VState) -> None:
        """memcpy/struct assignment: field-level facts of the source object carry over to the destination."""
        dcell, scell = f.deref_cell(dst), f.deref_cell(src)
        if dcell is not None and scell is not None:
            n = len(scell)
            for k, v in list(st.cells.items()):
                if len(k) > n and k[:n] == scell:
                    st.cells[dcell + k[n:]] = v
        if not self.effects:
            return
        for os_ in self.pt.of(src):
            for k, v in list(self.mem.items()):
                if k.kind == os_.kind and k.key == os_.key and len(k.path) > len(os_.path) and \
                        k.path[:len(os_.path)] == os_.path:
                    for od in self.pt.of(dst):
                        if od.kind != "func":
                            self.mem_join(Obj(od.kind, od.key, (od.path + k.path[len(os_.path):])[:3]), v)

    def kill_after_call(self, f: Function, ins: Call, st: VState) -> None:
        passed = set()
        for a in ins.args:
            if isinstance(a, Var):
                c = f.acell.get(a)
                if c is not None:
                    passed.add(c[0])
                for o in self.pt.of(a):
                    if o.kind == "var":
                        passed.add(o.key)
        for k in list(st.cells):
            root = k[0]
            if "*" in k or (isinstance(root, Var) and (root.kind in ("global", "string") or root in passed)):
                del st.cells[k]

    # ------------------------------------------------------------------ sinks
    def obj_name(self, o: Obj | None) -> str:
        if o is None:
            return "the buffer"
        suffix = "".join("." + p for p in o.path)
        if o.kind == "var":
            return o.key.name.split("@")[0] + suffix
        if o.kind == "str":
            return "a string literal"
        if o.kind == "heap":
            site = self.p.sites.get(o.key)
            line = site[1].loc[1] if site else "?"
            return f"the heap buffer allocated at line {line}{suffix}"
        if o.kind == "entry":
            return "the caller's buffer"
        return repr(o)

    def obj_cwe(self, o: Obj | None, write: bool, under: bool = False) -> int:
        if under:
            return 124 if write else 127
        if not write:
            return 126
        if o is None:
            return 787
        if o.kind == "heap":
            site = self.p.sites.get(o.key)
            if site is not None and ALLOCATORS.get(site[1].name) is not None and ALLOCATORS[site[1].name].stack:
                return 121
            return 122
        return 121 if self.pt.is_stack(o) else 787

    def dest(self, ptr) -> tuple:
        best = (None, None)
        for o in self.pt.of(ptr):
            s = self.pt.size_of(o)
            if s and (best[0] is None or s < best[0]):
                best = (s, o)
        return best

    def call_path(self, src: str, dst: str, limit: int = 6) -> list:
        if src == dst:
            return []
        for a, b in ((src, dst), (dst, src)):
            prev = {a: None}
            queue = deque([a])
            while queue:
                n = queue.popleft()
                if n == b:
                    break
                for m in self.graph.get(n, ()):
                    if m not in prev:
                        prev[m] = n
                        queue.append(m)
            if b in prev:
                path, n = [], b
                while prev[n] is not None:
                    p = prev[n]
                    path.append((p, self.callsite.get((p, n), ("", 0, 0)), n))
                    n = p
                return list(reversed(path))[:limit]
        return []

    def steps_for(self, f: Function, av: AV | None, loc: tuple, msg: str) -> list:
        steps = []
        if av is not None:
            for sid in sorted(av.taint)[:2]:
                s = self.sources[sid]
                steps.append(Step(s.loc[0], s.loc[1], s.loc[2], f"source: {s.label}", s.function))
                for caller, cloc, callee in self.call_path(s.function, f.name):
                    if cloc[1]:
                        steps.append(Step(cloc[0], cloc[1], cloc[2],
                                          f"the value flows through the call from {caller.split('@')[0]}() "
                                          f"to {callee.split('@')[0]}()", caller))
        steps.append(Step(loc[0], loc[1], loc[2], msg, f.name))
        return steps

    def emit(self, rule: str, f: Function, block, idx: int, ins, msg: str, av: AV | None = None, cwe: int = 0,
             confidence: str = "high", condition: dict | None = None, details: dict | None = None) -> None:
        key = (rule, ins.loc)
        if key in self.reported:
            return
        self.reported.add(key)
        self.findings.append(Finding(rule, msg, ins.loc[0], ins.loc[1], ins.loc[2], f.name,
                                     steps=self.steps_for(f, av, ins.loc, msg), confidence=confidence, cwe=cwe,
                                     sink=(block.id, idx), condition=condition, details=details or {}))

    def check_call(self, f: Function, block, idx: int, ins: Call, st: VState) -> None:
        name, args = ins.name, ins.args
        spec = COPY_SINKS.get(name)
        if spec is not None and spec.size < len(args):
            self.check_copy(f, block, idx, ins, st, spec)
        sc = STRING_COPY_SINKS.get(name)
        if sc is not None and sc[1] is not None and max(sc) < len(args):
            self.check_strcpy(f, block, idx, ins, st, sc)
        sn = STRNCAT_SINKS.get(name)
        if sn is not None and max(sn) < len(args):
            self.check_strncat(f, block, idx, ins, st, sn)
        k = FORMAT_SINKS.get(name)
        if k is not None and k < len(args):
            c = self.content(f, args[k], st)
            if c is not None and c.taint:
                self.emit("FPX006", f, block, idx, ins,
                          f"attacker-controlled data is used as the format string of {name}()", c,
                          condition={"kind": "reach"}, details={"arg": k, "arg_text": _text(ins, k)})
        for k in COMMAND_SINKS.get(name, ()):
            if k < len(args):
                c = self.content(f, args[k], st)
                if c is not None and c.taint:
                    self.emit("FPX007", f, block, idx, ins,
                              f"attacker-controlled data reaches the command interpreter through {name}()", c,
                              condition={"kind": "reach"}, details={"arg": k, "arg_text": _text(ins, k)})
                    break
        if name in ALLOCATORS and name not in CHECKED_MUL:
            self.check_alloc(f, block, idx, ins, st)

    def offset(self, f: Function, ptr, st: VState) -> AV:
        """Byte offset of a pointer from the start of the object it points to (UNKNOWN when not known)."""
        if not isinstance(ptr, Var):
            return UNKNOWN
        v = self.val(f, ptr, st)
        return UNKNOWN if is_empty(v) or v.taint else v

    def check_copy(self, f: Function, block, idx: int, ins: Call, st: VState, spec) -> None:
        n_op = ins.args[spec.size]
        n = self.val(f, n_op, st)
        name = ins.name
        for write, k in ((True, spec.dst), (False, spec.src)):
            if k is None or k >= len(ins.args):
                continue
            buf = ins.args[k]
            size, obj = self.dest(buf)
            if spec.elements:
                es = pointee_size(self.typeof(buf))
                nb = arith("*", n, AV(es, es), None)
            else:
                nb = n
            off = self.offset(f, buf, st)
            oname = self.obj_name(obj)
            details = {"size_arg": spec.size, "buffer_arg": k, "buffer_size": size, "buffer": oname,
                       "write": write, "size_text": _text(ins, spec.size), "buffer_text": _text(ins, k)}
            if size is not None and off.hi is not None and off.hi < 0 and off.hi > -SMALL:
                msg = (f"{name}() {'writes' if write else 'reads'} at {-off.hi} or more bytes before the start "
                       f"of {oname}")
                self.emit("FPX003" if write else "FPX016", f, block, idx, ins, msg, None,
                          cwe=124 if write else 127, condition={"kind": "reach"}, details=details)
                continue
            if not write and name in STOPS_AT_NUL:
                continue  # reads stop at the terminator: only reads before the start are certain
            if size is not None and off.lo is not None and off.lo > 0:
                size = max(size - off.lo, 0)
                details["buffer_size"] = size
            cond = {"kind": "gt", "value": n_op, "bound": size if size is not None else (1 << 31)}
            if spec.elements:
                cond = {"kind": "reach"}
            if nb.taint and not nb.sym:
                if size is not None and nb.hi is not None and nb.hi <= size:
                    continue
                if size is None and nb.hi is not None and nb.hi < SMALL:
                    continue
                if nb.signlost:
                    rule = "FPX005"
                    msg = (f"signed length is checked only against an upper bound, so a negative value becomes a "
                           f"huge size in {name}()")
                elif size is not None and nb.hi is not None and nb.hi < SMALL:
                    rule = "FPX004" if nb.hi == size + 1 else "FPX001"
                    msg = f"attacker-controlled length is bounded by {nb.hi}, but {oname} holds only {size} bytes"
                else:
                    rule = "FPX001"
                    msg = f"attacker-controlled length reaches {name}() without an upper bound"
                    if size:
                        msg += f" ({oname} holds {size} bytes)"
                if not write and rule == "FPX001":
                    rule = "FPX016"
                cwe = self.obj_cwe(obj, write) if rule in ("FPX001", "FPX016") else 0
                self.emit(rule, f, block, idx, ins, msg, nb, cwe=cwe, condition=cond, details=details)
            elif not nb.taint and size is not None and nb.lo is not None and nb.lo > size:
                msg = (f"{name}() {'writes' if write else 'reads'} {nb.lo} bytes but {oname} holds only "
                       f"{size} bytes")
                self.emit("FPX003" if write else "FPX016", f, block, idx, ins, msg, None,
                          cwe=self.obj_cwe(obj, write), condition=cond, details=details)

    def check_strcpy(self, f: Function, block, idx: int, ins: Call, st: VState, spec) -> None:
        d, s = spec
        size, obj = self.dest(ins.args[d])
        if size is None:
            return
        elem = pointee_size(self.typeof(ins.args[d]))
        oname = self.obj_name(obj)
        details = {"buffer_arg": d, "buffer_size": size, "buffer": oname, "write": True,
                   "buffer_text": _text(ins, d), "source_text": _text(ins, s)}
        soff = self.offset(f, ins.args[s], st)
        if soff.hi is not None and -SMALL < soff.hi < 0:
            _ssize, sobj = self.dest(ins.args[s])
            msg = f"{ins.name}() reads at {-soff.hi} or more bytes before the start of {self.obj_name(sobj)}"
            self.emit("FPX016", f, block, idx, ins, msg, None, cwe=127, condition={"kind": "reach"}, details=details)
            return
        off = self.offset(f, ins.args[d], st)
        if off.hi is not None and off.hi < 0 and off.hi > -SMALL:
            msg = f"{ins.name}() writes at {-off.hi} or more bytes before the start of {oname}"
            self.emit("FPX003", f, block, idx, ins, msg, None, cwe=124, condition={"kind": "reach"},
                      details=details)
            return
        if off.lo is not None and off.lo > 0:
            size = max(size - off.lo, 0)
        bounds = self.strlen_bounds(ins.args[s])
        if bounds is not None:
            if (bounds[0] + 1) * elem > size:
                msg = (f"{ins.name}() copies a string of {bounds[0]} characters plus its terminator into {oname}, "
                       f"which holds {size} bytes")
                self.emit("FPX003", f, block, idx, ins, msg, None, cwe=self.obj_cwe(obj, True),
                          condition={"kind": "reach"}, details=details)
            return
        c = self.content(f, ins.args[s], st)
        if c is not None and c.taint:
            sizes = [self.pt.size_of(o) for o in self.pt.of(ins.args[s])]
            if sizes and all(sizes) and max(sizes) <= size:
                return
            msg = (f"attacker-controlled string of unbounded length is copied into {oname} ({size} bytes) "
                   f"by {ins.name}()")
            self.emit("FPX001", f, block, idx, ins, msg, c, cwe=120, condition={"kind": "reach"}, details=details)

    def check_strncat(self, f: Function, block, idx: int, ins: Call, st: VState, spec) -> None:
        d, s, k = spec
        size, obj = self.dest(ins.args[d])
        if size is None:
            return
        es = pointee_size(self.typeof(ins.args[d]))
        n = self.val(f, ins.args[k], st)
        if n.lo is None or n.lo < 0:
            return
        src = self.strlen_bounds(ins.args[s])
        add = n.lo if src is None else min(n.lo, src[0])
        if (add + 1) * es > size:
            oname = self.obj_name(obj)
            msg = f"{ins.name}() appends {add} characters to {oname}, which holds {size} bytes"
            self.emit("FPX003", f, block, idx, ins, msg, None, cwe=self.obj_cwe(obj, True),
                      condition={"kind": "reach"}, details={"buffer": oname, "buffer_size": size, "write": True})

    def is_write(self, block, idx: int, addr: Var) -> bool:
        for ins in block.all()[idx + 1:]:
            if isinstance(ins, Store) and ins.addr is addr:
                return True
            if isinstance(ins, Load) and ins.addr is addr:
                return False
            if isinstance(ins, (FieldAddr, IndexAddr)) and ins.base is addr:
                return self.is_write(block, block.all().index(ins), ins.dst)
            if isinstance(ins, Call) and addr in ins.args:
                return ins.name in COPY_SINKS or ins.name in CONTENT_COPY
        return False

    def check_index(self, f: Function, block, idx: int, ins: IndexAddr, st: VState) -> None:
        dt = ins.dst.ctype
        elem = dt.elem.size if dt.kind == "ptr" and dt.elem is not None and dt.elem.size else None
        best, obj = None, None
        for o in self.pt.of(ins.base):
            t = self.pt.obj_type(o)
            n = None
            if t is not None and t.kind == "array" and t.count:
                n = t.count
            elif o.kind == "heap" and not o.path and elem:
                size = self.p.heap_sizes.get(o.key)
                n = size // elem if size else None
            if n is None:
                return
            if best is None or n < best:
                best, obj = n, o
        if best is None:
            return
        count = best
        iv = self.val(f, ins.index, st)
        base_off = self.offset(f, ins.base, st)
        es = pointee_size(ins.dst.ctype)
        if base_off.lo is not None and base_off.hi is not None and (base_off.lo, base_off.hi) != (0, 0):
            iv = arith("+", iv, AV(base_off.lo // es, base_off.hi // es), None)
        write = self.is_write(block, idx, ins.dst)
        oname = self.obj_name(obj)
        details = {"count": count, "buffer": oname, "write": write, "index": repr(ins.index)}
        cond = {"kind": "oob", "value": ins.index, "count": count}
        if iv.taint and not iv.sym:
            lo_bad = iv.lo is None or iv.lo < 0
            hi_bad = iv.hi is None or iv.hi >= count
            if not (lo_bad or hi_bad):
                return
            if not lo_bad and iv.hi == count:
                rule, msg, cwe = "FPX004", f"index can be {count}, one past the end of {oname} ({count} elements)", 0
            elif lo_bad and not hi_bad:
                rule, msg, cwe = "FPX002", f"attacker-controlled index can be negative when indexing {oname}", 129
            else:
                rule = "FPX002"
                msg = f"attacker-controlled index is not checked against the size of {oname} ({count} elements)"
                cwe = 129
            self.emit(rule, f, block, idx, ins, msg, iv, cwe=cwe, condition=cond, details=details)
            return
        if iv.taint:
            return
        rule = "FPX003" if write else "FPX016"
        if iv.lo is not None and iv.lo >= count:
            where = str(iv.lo) if iv.exact else f">= {iv.lo}"
            self.emit(rule, f, block, idx, ins, f"index {where} is past the end of {oname} ({count} elements)",
                      None, cwe=self.obj_cwe(obj, write), condition=cond, details=details)
        elif iv.hi is not None and iv.hi < 0:
            self.emit(rule, f, block, idx, ins, f"negative index ({iv.hi}) into {oname}", None,
                      cwe=self.obj_cwe(obj, write, under=True), condition=cond, details=details)
        elif iv.lo is not None and iv.lo >= 0 and iv.hi is not None and count <= iv.hi < SMALL:
            r = "FPX004" if iv.hi == count else rule
            self.emit(r, f, block, idx, ins, f"index can reach {iv.hi}, past the end of {oname} ({count} elements)",
                      None, cwe=0 if r == "FPX004" else self.obj_cwe(obj, write), confidence="medium",
                      condition=cond, details=details)
        elif iv.lo is not None and -SMALL < iv.lo < 0 and iv.hi is not None and iv.hi < SMALL:
            self.emit(rule, f, block, idx, ins, f"index can be negative ({iv.lo}) when indexing {oname}", None,
                      cwe=self.obj_cwe(obj, write, under=True), confidence="medium", condition=cond,
                      details=details)

    def find_mul(self, f: Function, op) -> BinOp | None:
        for _ in range(6):
            if not (isinstance(op, Var) and op.kind == "temp"):
                return None
            d = f.defs.get(op)
            if isinstance(d, BinOp) and d.op == "*":
                return d
            if isinstance(d, Assign):
                op = d.src
                continue
            return None
        return None

    def check_alloc(self, f: Function, block, idx: int, ins: Call, st: VState) -> None:
        spec = ALLOCATORS[ins.name]
        if len(spec.size) != 1 or spec.size[0] >= len(ins.args):
            return
        k = spec.size[0]
        n = self.val(f, ins.args[k], st)
        if not n.taint or n.sym:
            return
        text = _text(ins, k)
        details = {"size_arg": k, "size_text": text}
        mul = self.find_mul(f, ins.args[k])
        if mul is not None:
            a, b = self.val(f, mul.a, st), self.val(f, mul.b, st)
            tmax = mul.dst.ctype.max_value() if mul.dst.ctype.is_int else (1 << 64) - 1
            if None in (a.lo, a.hi, b.lo, b.hi) or a.lo < 0 or b.lo < 0 or a.hi * b.hi > tmax:
                self.emit("FPX008", f, block, idx, ins,
                          f"allocation size {text or 'expression'} multiplies an attacker-controlled value and can "
                          f"wrap around", join(a, b), condition={"kind": "reach"}, details=details)
        # Reported independently of FPX008: an overflow check alone still leaves the size attacker-controlled.
        if n.hi is None or n.hi >= (1 << 31):
            limit = "has no upper bound" if n.hi is None else f"is bounded only by {n.hi} bytes"
            self.emit("FPX009", f, block, idx, ins,
                      f"attacker-controlled allocation size passed to {ins.name}() {limit}", n,
                      condition={"kind": "reach"}, details=dict(details))


def _punch(a: AV, c: int) -> AV:
    lo, hi = a.lo, a.hi
    if lo is not None and lo == c:
        lo += 1
    if hi is not None and hi == c:
        hi -= 1
    if lo is not None and hi is not None and lo > hi:
        return EMPTY
    return replace(a, lo=lo, hi=hi)


def pointee_size(t: CType | None) -> int:
    """Size of the element a pointer of type ``t`` steps over (arrays unwrap to their element)."""
    e = t.elem if t is not None and t.kind == "ptr" else t
    while e is not None and e.kind == "array" and e.elem is not None:
        e = e.elem
    return e.size if e is not None and e.size else 1


def _text(ins: Call, k: int) -> str:
    return ins.arg_text[k] if k < len(ins.arg_text) else ""
