"""Bounded symbolic execution with Z3: confirms findings with a concrete witness or refutes infeasible ones.

For a finding at a sink in function F, paths from F's entry are enumerated that pass the finding's events (an
allocation, a free) in order and reach the sink, unrolling loops a bounded number of times. Each path is executed
symbolically over bit-vectors with C signedness, and the sink condition (``n > size``, ``index >= count``,
``p == NULL``, "allocated, not freed, not escaped") is checked together with the path's branch conditions.

A finding is refuted only when every path was enumerated within the bounds and none is satisfiable; otherwise the
verdict is "sat" (with input values that reach the bug) or "unknown".
"""

from __future__ import annotations

import z3

from ..ir import (
    AddrOf,
    Assign,
    BinOp,
    Branch,
    Call,
    Const,
    CType,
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
from ..models import DEALLOCATORS, NO_ESCAPE, PURE
from .pointsto import site_id

MAX_PATHS = 300
LOOP_BOUND = 12
TIMEOUT_MS = 3000


def _bits(t: CType | None) -> int:
    if t is None:
        return 64
    if t.kind == "int" and t.bits:
        return t.bits
    return 64


def _signed(t: CType | None) -> bool:
    return bool(t is not None and t.kind == "int" and t.signed)


class PathExec:
    def __init__(self, f: Function, summaries: dict | None, targets=None, consts: dict | None = None,
                 param_bounds: dict | None = None):
        self.f = f
        self.summaries = summaries or {}
        self.targets = targets
        self.consts = consts or {}
        self.param_bounds = param_bounds or {}
        self.env: dict = {}
        self.mem: dict = {}
        self.cons: list = []
        self.n = 0
        self.symbols: dict = {}
        self.leak_site: str | None = None
        self.holders: set = set()
        self.alloc_ptr = None
        self.freed = False
        self.escaped = False

    def fresh(self, bits: int, name: str = "v"):
        self.n += 1
        return z3.BitVec(f"{name}#{self.n}", bits)

    def clone(self) -> PathExec:
        c = PathExec.__new__(PathExec)
        c.f, c.summaries, c.targets, c.consts = self.f, self.summaries, self.targets, self.consts
        c.param_bounds = self.param_bounds
        c.env, c.mem, c.cons = dict(self.env), dict(self.mem), list(self.cons)
        c.n, c.symbols = self.n, dict(self.symbols)
        c.leak_site, c.holders, c.alloc_ptr = self.leak_site, set(self.holders), self.alloc_ptr
        c.freed, c.escaped = self.freed, self.escaped
        return c

    def initial(self, v: Var):
        s = z3.BitVec(f"{v.name}", _bits(v.ctype))
        self.symbols[v.name] = (s, _signed(v.ctype))
        bounds = self.param_bounds.get((self.f.name, v.index)) if v.kind == "param" else None
        if bounds is not None:
            lo, hi = bounds
            bits = _bits(v.ctype)
            if _signed(v.ctype):
                if lo is not None and -(1 << (bits - 1)) <= lo < (1 << (bits - 1)):
                    self.cons.append(s >= lo)
                if hi is not None and -(1 << (bits - 1)) <= hi < (1 << (bits - 1)):
                    self.cons.append(s <= hi)
            else:
                if lo is not None and 0 <= lo < (1 << bits):
                    self.cons.append(z3.UGE(s, lo))
                if hi is not None and 0 <= hi < (1 << bits):
                    self.cons.append(z3.ULE(s, hi))
        return s

    def bv(self, x, bits: int, signed: bool):
        if z3.is_bool(x):
            return z3.If(x, z3.BitVecVal(1, bits), z3.BitVecVal(0, bits))
        w = x.size()
        if w == bits:
            return x
        if w > bits:
            return z3.Extract(bits - 1, 0, x)
        return z3.SignExt(bits - w, x) if signed else z3.ZeroExt(bits - w, x)

    def val(self, op, bits: int | None = None):
        if isinstance(op, Const):
            b = bits or _bits(op.ctype)
            return z3.BitVecVal(op.value % (1 << b), b)
        if isinstance(op, FuncRef):
            return z3.BitVecVal(0x1000, bits or 64)
        if isinstance(op, Var):
            x = self.env.get(op)
            if x is None:
                x = self.initial(op) if op.kind == "param" else self.fresh(_bits(op.ctype), op.name)
                self.env[op] = x
            if bits is not None:
                return self.bv(x, bits, _signed(op.ctype))
            return x
        return self.fresh(bits or 64)

    def typeof(self, op) -> CType | None:
        return op.ctype if isinstance(op, (Var, Const)) else None

    def cond(self, op):
        x = self.val(op)
        return x if z3.is_bool(x) else x != 0

    def holds(self, op) -> bool:
        if isinstance(op, Var):
            return op in self.holders
        return False

    # ------------------------------------------------------------------ instructions
    def exec(self, ins) -> None:
        if isinstance(ins, Assign):
            self.env[ins.dst] = self.bv(self.val(ins.src), _bits(ins.dst.ctype), _signed(self.typeof(ins.src))) \
                if not isinstance(ins.src, Const) else self.val(ins.src, _bits(ins.dst.ctype))
            self.track_copy(ins.dst, ins.src)
        elif isinstance(ins, BinOp):
            self.binop(ins)
        elif isinstance(ins, UnOp):
            bits = _bits(ins.dst.ctype)
            a = self.bv(self.val(ins.a), bits, _signed(self.typeof(ins.a)))
            if ins.op == "-":
                self.env[ins.dst] = -a
            elif ins.op == "~":
                self.env[ins.dst] = ~a
            else:
                self.env[ins.dst] = z3.If(a == 0, z3.BitVecVal(1, bits), z3.BitVecVal(0, bits))
        elif isinstance(ins, (AddrOf, FieldAddr, IndexAddr)):
            p = self.fresh(64, "addr")
            self.cons.append(p != 0)
            self.env[ins.dst] = p
        elif isinstance(ins, Load):
            cell = ins.cell
            element = isinstance(self.f.defs.get(ins.addr), IndexAddr)
            if cell is not None and len(cell) == 1 and cell[0] in self.consts:
                x = z3.BitVecVal(self.consts[cell[0]] % (1 << _bits(ins.dst.ctype)), _bits(ins.dst.ctype))
            elif cell is not None and cell in self.mem and not element:
                x = self.mem[cell]
            else:
                name = _cell_name(cell) if cell is not None else "mem"
                x = self.fresh(_bits(ins.dst.ctype), name)
                if cell is not None and not element:
                    self.mem[cell] = x
                    self.symbols.setdefault(name, (x, _signed(ins.dst.ctype)))
            self.env[ins.dst] = self.bv(x, _bits(ins.dst.ctype), _signed(ins.dst.ctype)) if not z3.is_bool(x) else x
            if cell is not None and cell in self.holders:
                self.holders.add(ins.dst)
        elif isinstance(ins, Store):
            cell = ins.cell
            if cell is not None:
                n = len(cell)
                for k in [k for k in self.mem if len(k) > n and k[:n] == cell]:
                    del self.mem[k]
                if isinstance(self.f.defs.get(ins.addr), IndexAddr):
                    self.mem.pop(cell, None)  # one element of a collapsed array: forget, do not overwrite
                else:
                    self.mem[cell] = self.val(ins.src)
                if self.holds(ins.src):
                    if "*" in cell or not (isinstance(cell[0], Var) and cell[0].kind == "local"):
                        self.escaped = True
                    else:
                        self.holders.add(cell)
                elif cell in self.holders:
                    self.holders.discard(cell)
            else:
                for k in [k for k in self.mem if "*" in k]:
                    del self.mem[k]
                if self.holds(ins.src):
                    self.escaped = True
        elif isinstance(ins, Call):
            self.call(ins)
        elif isinstance(ins, Havoc):
            self.env[ins.dst] = self.fresh(_bits(ins.dst.ctype), "havoc")
        elif isinstance(ins, Return):
            if self.holds(ins.value):
                self.escaped = True

    def binop(self, ins: BinOp) -> None:
        op = ins.op
        ta, tb = self.typeof(ins.a), self.typeof(ins.b)
        if op in ("<", ">", "<=", ">=", "==", "!="):
            bits = max(_bits(ta), _bits(tb))
            signed = _signed(ta) and _signed(tb)
            a = self.bv(self.val(ins.a), bits, _signed(ta))
            b = self.bv(self.val(ins.b), bits, _signed(tb))
            if op == "==":
                r = a == b
            elif op == "!=":
                r = a != b
            elif signed:
                r = {"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[op]
            else:
                r = {"<": z3.ULT(a, b), ">": z3.UGT(a, b), "<=": z3.ULE(a, b), ">=": z3.UGE(a, b)}[op]
            self.env[ins.dst] = r
            return
        bits = _bits(ins.dst.ctype)
        signed = _signed(ins.dst.ctype)
        a = self.bv(self.val(ins.a), bits, _signed(ta))
        b = self.bv(self.val(ins.b), bits, _signed(tb))
        if op == "+":
            r = a + b
        elif op == "-":
            r = a - b
        elif op == "*":
            r = a * b
        elif op == "/":
            r = (a / b) if signed else z3.UDiv(a, b)
            self.cons.append(b != 0)
        elif op == "%":
            r = z3.SRem(a, b) if signed else z3.URem(a, b)
            self.cons.append(b != 0)
        elif op == "<<":
            r = a << b
        elif op == ">>":
            r = (a >> b) if signed else z3.LShR(a, b)
        elif op == "&":
            r = a & b
        elif op == "|":
            r = a | b
        elif op == "^":
            r = a ^ b
        else:
            r = self.fresh(bits, "op")
        self.env[ins.dst] = r
        if op in ("+", "-") and ins.dst.ctype.kind == "ptr":
            if self.holds(ins.a) or self.holds(ins.b):
                self.holders.add(ins.dst)

    def track_copy(self, dst: Var, src) -> None:
        if self.holds(src):
            self.holders.add(dst)
        else:
            self.holders.discard(dst)

    def call(self, ins: Call) -> None:
        name = ins.name
        dst = ins.dst
        if dst is not None:
            x = self.fresh(_bits(dst.ctype), name or "call")
            self.env[dst] = x
        if dst is not None and self.leak_site is not None and site_id(self.f, ins) == self.leak_site:
            self.alloc_ptr = self.env[dst]
            self.holders = {dst}
            self.freed = self.escaped = False
            return
        if name in DEALLOCATORS:
            k = DEALLOCATORS[name]
            if k < len(ins.args) and self.holds(ins.args[k]):
                self.freed = True
            return
        held = [i for i, a in enumerate(ins.args) if self.holds(a)]
        if held:
            names = list(self.targets(ins)) if self.targets is not None else []
            sums = [self.summaries[n] for n in (names or [name]) if n in self.summaries]
            if sums:
                for summ in sums:
                    for i in held:
                        if (f"${i}",) in summ.frees:
                            self.freed = True
                        if any(ap[0] == f"${i}" for ap in summ.escapes) or summ.ret_ap == (f"${i}",):
                            self.escaped = True
                            if summ.ret_ap == (f"${i}",) and dst is not None:
                                self.holders.add(dst)
            elif name not in NO_ESCAPE and name not in PURE:
                self.escaped = True
        if name not in PURE:
            passed = {self.f.acell[a][0] for a in ins.args if isinstance(a, Var) and a in self.f.acell}
            for k in [k for k in self.mem if "*" in k or (isinstance(k[0], Var) and (
                    k[0].kind == "global" or k[0] in passed))]:
                del self.mem[k]


class SymExec:
    def __init__(self, program: Program, summaries: dict | None = None, pt=None, consts: dict | None = None,
                 param_bounds: dict | None = None):
        self.p = program
        self.summaries = summaries or {}
        self.targets = pt.targets if pt is not None else None
        self.consts = consts or {}
        self.param_bounds = param_bounds or {}

    def check(self, finding) -> tuple[str, dict | None]:
        """Depth-first symbolic execution from the entry, pruning infeasible prefixes as it goes."""
        f = self.p.functions.get(finding.function)
        if f is None or finding.sink is None:
            return "unknown", None
        cond = finding.condition or {"kind": "reach"}
        events = [tuple(e) for e in finding.events if e]
        tb, ti = tuple(finding.sink)
        reach = {tb}
        frontier = [tb]
        while frontier:
            b = frontier.pop()
            for p in f.blocks[b].preds:
                if p not in reach:
                    reach.add(p)
                    frontier.append(p)
        if 0 not in reach:
            return "unsat", None
        root = PathExec(f, self.summaries, self.targets, self.consts, self.param_bounds)
        if cond.get("kind") == "leak":
            root.leak_site = cond.get("site")
        stack = [(0, (0,), 0, root)]
        truncated = False
        budget = 3000
        sinks = 0
        while stack:
            budget -= 1
            if budget <= 0 or sinks >= MAX_PATHS:
                return "unknown", None
            bid, path, ev, ex = stack.pop()
            block = f.blocks[bid]
            consumed = None
            while ev < len(events) and events[ev][0] == bid:
                consumed = events[ev][1]
                ev += 1
            if bid == tb and ev == len(events) and (consumed is None or consumed < ti):
                sinks += 1
                verdict, witness = self.at_sink(block, ti, ex.clone(), cond)
                if verdict == "sat":
                    return "sat", witness
                if verdict == "unknown":
                    truncated = True
            for ins in block.instrs:
                ex.exec(ins)
            t = block.term
            succs = [s for s in block.succs if s in reach]
            for s in succs:
                child = ex.clone() if len(succs) > 1 else ex
                if isinstance(t, Branch) and t.t != t.f:
                    c = child.cond(t.cond)
                    child.cons.append(c if s == t.t else z3.Not(c))
                    if not self.feasible(child.cons):
                        continue
                if path.count(s) >= LOOP_BOUND:
                    truncated = True
                    continue
                stack.append((s, path + (s,), ev, child))
        return ("unknown" if truncated else "unsat"), None

    def feasible(self, cons: list) -> bool:
        last = z3.simplify(cons[-1]) if cons else z3.BoolVal(True)
        if z3.is_true(last):
            return True
        if z3.is_false(last):
            return False
        s = z3.Solver()
        s.set("timeout", 500)
        s.add(*cons)
        return s.check() != z3.unsat

    def at_sink(self, block, ti: int, ex: PathExec, cond: dict):
        instrs = block.instrs
        for ins in instrs[:min(ti, len(instrs))]:
            ex.exec(ins)
        if ti >= len(instrs) and isinstance(block.term, Return):
            ex.exec(block.term)
        goal = self.goal(ex, cond)
        if goal is None:
            return "unknown", None
        s = z3.Solver()
        s.set("timeout", TIMEOUT_MS)
        s.add(*ex.cons)
        s.add(goal)
        r = s.check()
        if r == z3.sat:
            m = s.model()
            witness = {}
            for name, (sym, signed) in ex.symbols.items():
                v = m.eval(sym, model_completion=False)
                if z3.is_bv_value(v):
                    witness[name] = _signed_value(v.as_long(), sym.size()) if signed else v.as_long()
            value = cond.get("value")
            if isinstance(value, Var) and value in ex.env and not z3.is_bool(ex.env[value]):
                v = m.eval(ex.env[value], model_completion=True)
                if z3.is_bv_value(v):
                    witness["<sink value>"] = v.as_long()
            return "sat", witness
        if r == z3.unsat:
            return "unsat", None
        return "unknown", None

    def goal(self, ex: PathExec, cond: dict):
        kind = cond.get("kind")
        if kind in ("reach", "order", None):
            return z3.BoolVal(True)
        if kind == "gt":
            value, bound = cond["value"], cond.get("bound")
            if bound is None:
                return z3.BoolVal(True)
            x = ex.val(value)
            if z3.is_bool(x):
                return z3.BoolVal(False)
            x = ex.bv(x, 64, _signed(ex.typeof(value)))
            return z3.UGT(x, z3.BitVecVal(bound, 64))
        if kind == "oob":
            value, count = cond["value"], cond["count"]
            x = ex.val(value)
            if z3.is_bool(x):
                return z3.BoolVal(False)
            signed = _signed(ex.typeof(value))
            x = ex.bv(x, 64, signed)
            hi = z3.UGE(x, z3.BitVecVal(count, 64)) if not signed else x >= count
            return z3.Or(x < 0, hi) if signed else hi
        if kind == "null":
            x = ex.val(cond["value"])
            return z3.BoolVal(False) if z3.is_bool(x) else x == 0
        if kind == "leak":
            if ex.alloc_ptr is None or ex.freed or ex.escaped:
                return z3.BoolVal(False)
            return ex.alloc_ptr != 0
        return None


def _signed_value(v: int, bits: int) -> int:
    return v - (1 << bits) if v >> (bits - 1) else v


def _cell_name(cell: tuple) -> str:
    root = cell[0]
    s = root.name.split("@")[0].removesuffix(".in") if isinstance(root, Var) else "?"
    steps = list(cell[1:])
    i = 0
    while i < len(steps):
        step = steps[i]
        if step == "*":
            if i + 1 < len(steps) and steps[i + 1] not in ("*",):
                s = f"{s}->{steps[i + 1]}"
                i += 2
                continue
            s = f"*{s}"
        else:
            s = f"{s}.{step}"
        i += 1
    return s
