"""Andersen-style (inclusion-based) points-to analysis over the whole program.

Field-sensitive (paths up to three fields deep), array-insensitive, context-insensitive, with one heap object per
allocation site. Indirect calls are resolved on the fly as function objects flow into function pointers, which is
how kernel callbacks stored in ``struct file_operations`` initializers are connected to their callers.
"""

from __future__ import annotations

from collections import defaultdict, deque
from typing import NamedTuple

from ..ir import (
    AddrOf,
    Assign,
    BinOp,
    Call,
    Const,
    CType,
    FieldAddr,
    FuncRef,
    Function,
    IndexAddr,
    Load,
    Program,
    Return,
    Store,
    Var,
)
from ..models import ALLOCATORS, CONTENT_COPY, RETURNS_ARG, SOURCES


class Obj(NamedTuple):
    kind: str  # var, str, heap, func, entry
    key: object
    path: tuple = ()

    def field(self, name: str) -> Obj:
        if self.kind == "func":
            return self
        return Obj(self.kind, self.key, (self.path + (name,))[:3])

    def base(self) -> Obj:
        return Obj(self.kind, self.key, ())

    def __repr__(self) -> str:
        key = self.key.name if isinstance(self.key, Var) else self.key
        return f"{self.kind}:{key}{''.join('.' + p for p in self.path)}"


def site_id(f: Function, ins: Call) -> str:
    return f"{f.name}:{ins.loc[1]}:{ins.loc[2]}"


class PointsTo:
    def __init__(self, program: Program):
        self.program = program
        self.pts: dict = defaultdict(set)
        self.copy: dict = defaultdict(set)
        self.loads: dict = defaultdict(list)
        self.stores: dict = defaultdict(list)
        self.fields: dict = defaultdict(list)
        self.memcpys: dict = defaultdict(list)
        self.icalls: dict = defaultdict(list)
        self.callees: dict = defaultdict(set)  # Call -> defined function names
        self.cells_of: dict = defaultdict(set)  # base object -> field cells seen
        self.heap_types: dict = {}
        self.work: deque = deque()
        self.owner: dict = {}  # Call -> Function containing it

    # ---------------------------------------------------------------- constraint primitives
    def add(self, node, objs) -> None:
        cur = self.pts[node]
        new = [o for o in objs if o not in cur]
        if not new:
            return
        cur.update(new)
        for o in new:
            if o.path:
                self.cells_of[o.base()].add(o)
        self.work.append(node)

    def flow(self, src, dst) -> None:
        if isinstance(src, Var):
            if dst not in self.copy[src]:
                self.copy[src].add(dst)
                if self.pts.get(src):
                    self.add(dst, set(self.pts[src]))
        elif isinstance(src, FuncRef):
            self.add(dst, {Obj("func", src.name)})

    # ---------------------------------------------------------------- constraint generation
    def build(self) -> PointsTo:
        for f in self.program.all_functions():
            for _b, _i, ins in f.instructions():
                self.instr(f, ins)
        return self

    def instr(self, f: Function, ins) -> None:
        if isinstance(ins, Assign):
            self.flow(ins.src, ins.dst)
        elif isinstance(ins, BinOp):
            if ins.op in ("+", "-"):
                self.flow(ins.a, ins.dst)
                self.flow(ins.b, ins.dst)
        elif isinstance(ins, AddrOf):
            kind = "str" if ins.var.kind == "string" else "var"
            self.add(ins.dst, {Obj(kind, ins.var, tuple(ins.path)[:3])})
        elif isinstance(ins, FieldAddr):
            if isinstance(ins.base, Var):
                self.fields[ins.base].append((ins.dst, ins.field))
                if self.pts.get(ins.base):
                    self.work.append(ins.base)
        elif isinstance(ins, IndexAddr):
            self.flow(ins.base, ins.dst)
        elif isinstance(ins, Load):
            if isinstance(ins.addr, Var):
                self.loads[ins.addr].append(ins.dst)
                if self.pts.get(ins.addr):
                    self.work.append(ins.addr)
        elif isinstance(ins, Store):
            if isinstance(ins.addr, Var) and not isinstance(ins.src, Const):
                self.stores[ins.addr].append(ins.src)
                if self.pts.get(ins.addr):
                    self.work.append(ins.addr)
        elif isinstance(ins, Call):
            self.owner[ins] = f
            self.call(f, ins)
        elif isinstance(ins, Return):
            if ins.value is not None and f.ret_var is not None:
                self.flow(ins.value, f.ret_var)

    def call(self, f: Function, ins: Call) -> None:
        name = ins.name
        if name and name in self.program.functions:
            self.bind(ins, name)
            return
        if name:
            self.model(f, ins)
            return
        if isinstance(ins.callee, Var):
            self.icalls[ins.callee].append(ins)
            if self.pts.get(ins.callee):
                self.work.append(ins.callee)

    def bind(self, ins: Call, fname: str) -> None:
        if fname in self.callees[ins]:
            return
        g = self.program.functions.get(fname)
        if g is None:
            return
        self.callees[ins].add(fname)
        for i, a in enumerate(ins.args):
            if i < len(g.params):
                self.flow(a, g.params[i])
        if ins.dst is not None and g.ret_var is not None:
            self.flow(g.ret_var, ins.dst)

    def model(self, f: Function, ins: Call) -> None:
        name = ins.name
        site = site_id(f, ins)
        if name in ALLOCATORS and ins.dst is not None:
            self.program.sites[site] = (f.name, ins)
            spec = ALLOCATORS[name]
            size = 1
            for i in spec.size:
                a = ins.args[i] if i < len(ins.args) else None
                size = size * a.value if isinstance(a, Const) and size is not None else None
            if spec.size and size is not None:
                self.program.heap_sizes[site] = size
            self.add(ins.dst, {Obj("heap", site)})
            if name in ("strdup", "strndup", "kstrdup", "kstrndup", "kmemdup", "wcsdup") and ins.args:
                self.memcpy(ins.dst, ins.args[0])
        src = SOURCES.get(name)
        if src is not None and src.ret_content and ins.dst is not None:
            self.program.sites.setdefault(site, (f.name, ins))
            self.add(ins.dst, {Obj("heap", site)})
        if name in RETURNS_ARG and ins.dst is not None and RETURNS_ARG[name] < len(ins.args):
            self.flow(ins.args[RETURNS_ARG[name]], ins.dst)
        if name in CONTENT_COPY:
            d, s = CONTENT_COPY[name]
            if max(d, s) < len(ins.args):
                self.memcpy(ins.args[d], ins.args[s])

    def memcpy(self, dst, src) -> None:
        if isinstance(dst, Var) and isinstance(src, Var):
            pair = (dst, src)
            self.memcpys[dst].append(pair)
            self.memcpys[src].append(pair)
            self.work.append(dst)

    # ---------------------------------------------------------------- solving
    def solve(self) -> PointsTo:
        while self.work:
            n = self.work.popleft()
            objs = list(self.pts.get(n, ()))
            for d in list(self.copy.get(n, ())):
                self.add(d, objs)
            for dst in self.loads.get(n, ()):
                for o in objs:
                    self.flow_cell(o, dst)
            for src in self.stores.get(n, ()):
                for o in objs:
                    if o.kind == "func":
                        continue
                    if isinstance(src, FuncRef):
                        self.add(o, {Obj("func", src.name)})
                    else:
                        self.flow(src, o)
            for dst, name in self.fields.get(n, ()):
                self.add(dst, {o.field(name) for o in objs if o.kind != "func"})
            for d, s in self.memcpys.get(n, ()):
                for od in list(self.pts.get(d, ())):
                    for os_ in list(self.pts.get(s, ())):
                        self.flow_cell(os_, od)
                        for cell in list(self.cells_of.get(os_.base(), ())):
                            if cell.path[: len(os_.path)] == os_.path:
                                self.flow_cell(cell, Obj(od.kind, od.key, (od.path + cell.path[len(os_.path):])[:3]))
            for ins in self.icalls.get(n, ()):
                for o in objs:
                    if o.kind == "func":
                        self.bind(ins, o.key)
        self._heap_types()
        return self

    def flow_cell(self, src_obj: Obj, dst) -> None:
        """pts(dst) ⊇ pts(src_obj), where src_obj is a memory cell."""
        if dst not in self.copy[src_obj]:
            self.copy[src_obj].add(dst)
            if self.pts.get(src_obj):
                self.add(dst, set(self.pts[src_obj]))

    def _heap_types(self) -> None:
        for f in self.program.all_functions():
            for _b, _i, ins in f.instructions():
                d = ins.defs()
                if isinstance(d, Var) and d.ctype.kind == "ptr" and d.ctype.elem is not None and \
                        d.ctype.elem.kind in ("struct", "union", "int", "array"):
                    for o in self.pts.get(d, ()):
                        if o.kind == "heap" and not o.path:
                            self.heap_types.setdefault(o.key, d.ctype.elem)

    # ---------------------------------------------------------------- queries
    def of(self, v) -> frozenset:
        if isinstance(v, FuncRef):
            return frozenset({Obj("func", v.name)})
        if not isinstance(v, Var):
            return frozenset()
        return frozenset(self.pts.get(v, ()))

    def targets(self, ins: Call) -> set:
        return self.callees.get(ins, set())

    def obj_type(self, o: Obj) -> CType | None:
        if o.kind in ("var", "str"):
            t = o.key.ctype
        elif o.kind == "heap":
            t = self.heap_types.get(o.key)
            if t is None:
                return None
        else:
            return None
        for step in o.path:
            if t is None or t.kind not in ("struct", "union"):
                return None
            fields = self.program.records.get(t.name) or {}
            t = fields.get(step) if t.kind == "struct" else next(iter(fields.values()), None)
        return t

    def size_of(self, o: Obj) -> int | None:
        if o.kind == "heap" and not o.path:
            return self.program.heap_sizes.get(o.key)  # unknown unless the allocation size is a constant
        t = self.obj_type(o)
        return t.size if t is not None and t.size else None

    def is_stack(self, o: Obj) -> bool:
        return o.kind == "var" and isinstance(o.key, Var) and o.key.kind in ("local", "param")

    def callgraph(self) -> dict:
        graph: dict = defaultdict(set)
        for ins, names in self.callees.items():
            f = self.owner.get(ins)
            if f is not None:
                graph[f.name].update(names)
        return graph
