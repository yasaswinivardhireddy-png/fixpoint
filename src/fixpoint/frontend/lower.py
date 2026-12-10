"""Lowers libclang ASTs of C translation units into Fixpoint IR (see ``fixpoint.ir``)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from clang import cindex as ci

from ..ir import (
    INT,
    SIZE_T,
    VOID,
    AddrOf,
    Assign,
    BinOp,
    Block,
    Branch,
    Call,
    Const,
    CType,
    FieldAddr,
    FuncRef,
    Function,
    Halt,
    Havoc,
    IndexAddr,
    Jump,
    Load,
    Program,
    Return,
    Store,
    UnOp,
    Var,
)
from ..models import NORETURN
from . import clangx

K = ci.CursorKind
TK = ci.TypeKind

_SIGNED = {TK.CHAR_S, TK.SCHAR, TK.WCHAR, TK.SHORT, TK.INT, TK.LONG, TK.LONGLONG, TK.INT128}
_UNSIGNED = {TK.CHAR_U, TK.UCHAR, TK.CHAR16, TK.CHAR32, TK.USHORT, TK.UINT, TK.ULONG, TK.ULONGLONG, TK.UINT128}
_FLOATS = {TK.FLOAT, TK.DOUBLE, TK.LONGDOUBLE, TK.HALF, TK.FLOAT128}
_ARRAYS = {TK.CONSTANTARRAY, TK.INCOMPLETEARRAY, TK.VARIABLEARRAY, TK.DEPENDENTSIZEDARRAY}
_WRAPPERS = {K.PAREN_EXPR, K.UNEXPOSED_EXPR}
_PASSTHROUGH_BUILTINS = {"__builtin_expect", "__builtin_expect_with_probability", "__builtin_assume_aligned"}
KEEP_GOING = 0x200  # CXTranslationUnit_KeepGoing


def wrap_int(value: int, t: CType) -> int:
    if t.kind != "int" or t.bits <= 0:
        return value
    mask = (1 << t.bits) - 1
    value &= mask
    if t.signed and value >> (t.bits - 1):
        value -= 1 << t.bits
    return value


def fold(op: str, a: int, b: int, t: CType) -> int | None:
    """C semantics for constant operands of type ``t`` (None for division by zero and unknown operators)."""
    try:
        if op == "+":
            r = a + b
        elif op == "-":
            r = a - b
        elif op == "*":
            r = a * b
        elif op in ("/", "%"):
            if b == 0:
                return None
            q = abs(a) // abs(b) * (1 if (a >= 0) == (b >= 0) else -1)
            r = q if op == "/" else a - q * b
        elif op == "<<":
            r = a << b if 0 <= b < 128 else None
        elif op == ">>":
            r = a >> b if 0 <= b < 128 else None
        elif op == "&":
            r = a & b
        elif op == "|":
            r = a | b
        elif op == "^":
            r = a ^ b
        elif op in ("<", ">", "<=", ">=", "==", "!="):
            return int({"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b, "==": a == b, "!=": a != b}[op])
        else:
            return None
    except (OverflowError, ValueError):
        return None
    return None if r is None else wrap_int(r, t)


class Types:
    """Converts clang types to ``CType`` and records struct/union layouts in the program."""

    def __init__(self, program: Program):
        self.program = program
        self.cache: dict = {}

    def of(self, t: ci.Type) -> CType:
        t = t.get_canonical()
        key = (t.kind, t.spelling)
        hit = self.cache.get(key)
        if hit is not None:
            return hit
        k = t.kind
        size = t.get_size()
        size = size if size and size > 0 else None
        if k in _SIGNED or k in _UNSIGNED:
            ct = CType("int", (size or 4) * 8, k in _SIGNED, size or 4)
        elif k == TK.BOOL:
            ct = CType("int", 8, False, 1, name="_Bool")
        elif k == TK.ENUM:
            ct = CType("int", (size or 4) * 8, True, size or 4)
        elif k == TK.POINTER:
            ct = CType("ptr", 64, False, 8, elem=self.of(t.get_pointee()))
        elif k in _ARRAYS:
            count = t.element_count if k == TK.CONSTANTARRAY else None
            ct = CType("array", size=size, elem=self.of(t.element_type), count=count if count and count >= 0 else None)
        elif k == TK.RECORD:
            decl = t.get_declaration()
            kind = "union" if decl.kind == K.UNION_DECL else "struct"
            name = record_name(t)
            ct = CType(kind, size=size, name=name)
            self.cache[key] = ct  # before fields: records can point to themselves
            self.fields(t, name, kind)
            return ct
        elif k in (TK.FUNCTIONPROTO, TK.FUNCTIONNOPROTO):
            ct = CType("func")
        elif k == TK.VOID:
            ct = VOID
        elif k in _FLOATS:
            ct = CType("float", (size or 8) * 8, True, size)
        else:
            ct = CType("other", size=size)
        self.cache[key] = ct
        return ct

    def fields(self, t: ci.Type, name: str, kind: str) -> None:
        if name in self.program.records:
            return
        out: dict = {}
        self.program.records[name] = out
        if kind == "union":
            self.program.unions.add(name)
        try:
            members = list(t.get_fields())
        except Exception:  # noqa: BLE001 - incomplete types
            return
        for f in members:
            ft = self.of(f.type)
            if not f.spelling and ft.kind in ("struct", "union"):
                out.update(self.program.records.get(ft.name, {}))  # anonymous member: fields are visible here
            else:
                out[f.spelling] = ft


def record_name(t: ci.Type) -> str:
    name = t.get_declaration().type.get_canonical().spelling or t.spelling
    for q in ("const ", "volatile ", "restrict "):
        name = name.replace(q, "")
    return name.strip()


def ptr_to(t: CType) -> CType:
    return CType("ptr", 64, False, 8, elem=t)


@dataclass
class LReg:
    var: Var


@dataclass
class LMem:
    addr: object
    ctype: CType


class Lowerer:
    def __init__(self, program: Program, tu: ci.TranslationUnit, main_file: str, roots: list[str] | None = None):
        self.program = program
        self.tu = tu
        self.main = norm(main_file)
        self.roots = [norm(r) for r in roots] if roots else []
        self.types = Types(program)
        self.sources: dict[str, bytes] = {}
        self.strings: dict = program.strings
        if program.init is None:
            program.new_init()
        self.f: Function | None = None
        self.cur: int | None = None
        self.fvars: dict = {}
        self.names: set = set()
        self.ntemp = 0
        self.breaks: list[int] = []
        self.continues: list[int] = []
        self.labels: dict[str, int] = {}
        self.case_blocks: dict = {}
        self.addr_taken: set = set()
        self.lowered = 0

    # ----------------------------------------------------------------- helpers
    def in_project(self, path: str | None) -> bool:
        if not path:
            return False
        p = norm(path)
        if p == self.main:
            return True
        return any(p.startswith(r + os.sep) or p == r for r in self.roots)

    def loc(self, c: ci.Cursor):
        loc = c.location
        return (norm(loc.file.name) if loc.file else self.main, loc.line, loc.column)

    def ct(self, c: ci.Cursor) -> CType:
        return self.types.of(c.type)

    def text(self, c: ci.Cursor) -> str:
        ext = c.extent
        if ext.start.file is None or ext.end.file is None or ext.start.file.name != ext.end.file.name:
            return " ".join(t.spelling for t in c.get_tokens())
        name = ext.start.file.name
        data = self.sources.get(name)
        if data is None:
            try:
                with open(name, "rb") as fh:
                    data = fh.read()
            except OSError:
                data = b""
            self.sources[name] = data
        snippet = data[ext.start.offset:ext.end.offset].decode("utf-8", "replace")
        return snippet or " ".join(t.spelling for t in c.get_tokens())

    def func_name(self, c: ci.Cursor) -> str:
        name = c.spelling
        if c.linkage == ci.LinkageKind.INTERNAL:
            file = c.location.file.name if c.location.file else self.main
            # Static helpers outside the project (static inline functions in libc or kernel headers) are never
            # lowered; their plain name lets library models such as kzalloc_noprof or copy_to_user apply.
            if self.in_project(file):
                name = f"{name}@{os.path.basename(file)}"
        return name

    # ----------------------------------------------------------------- top level
    def run(self) -> None:
        for c in self.tu.cursor.get_children():
            try:
                self.top(c)
            except RecursionError:
                continue

    def top(self, c: ci.Cursor) -> None:
        file = c.location.file.name if c.location.file else None
        if c.kind == K.FUNCTION_DECL:
            if c.is_definition() and self.in_project(file):
                self.lower_function(c)
            else:
                self.prototype(c)
        elif c.kind == K.VAR_DECL:
            v = self.global_var(c)
            init = clangx.var_initializer(c)
            if c.is_definition() and v not in self.program.ginit_seen:
                if init is not None:
                    self.program.ginit_seen.add(v)
                    self.lower_global_init(v, init)
                elif v.ctype.is_int:
                    self.program.ginit.setdefault(v, 0)

    def prototype(self, c: ci.Cursor) -> None:
        name = self.func_name(c)
        if name in self.program.prototypes:
            return
        try:
            params = [self.types.of(a.type) for a in c.get_arguments()]
        except Exception:  # noqa: BLE001
            params = []
        self.program.prototypes[name] = (params, self.types.of(c.result_type))

    def global_var(self, c: ci.Cursor) -> Var:
        usr = c.get_usr() or f"{self.main}:{c.spelling}"
        v = self.program.globals.get(usr)
        if v is None:
            name = c.spelling
            parent = c.semantic_parent
            if parent is not None and parent.kind == K.FUNCTION_DECL:
                name = f"{parent.spelling}.{name}"
            elif c.linkage == ci.LinkageKind.INTERNAL:
                name = f"{name}@{os.path.basename(c.location.file.name) if c.location.file else ''}"
            v = Var(name, "global", self.types.of(c.type), None, mem=True, loc=self.loc(c))
            self.program.globals[usr] = v
        return v

    def lower_global_init(self, v: Var, init: ci.Cursor) -> None:
        saved = (self.f, self.cur, self.fvars)
        self.f = self.program.init
        self.cur = len(self.f.blocks) - 1
        self.fvars = {}
        try:
            if v.ctype.is_int:
                val = clangx.evaluate_int(init)
                if val is not None:
                    self.program.ginit[v] = wrap_int(val, v.ctype)
            self.init_into(self.addr_of(v, (), self.loc(init)), v.ctype, init)
        finally:
            self.f, self.cur, self.fvars = saved

    # ----------------------------------------------------------------- functions
    def lower_function(self, fc: ci.Cursor) -> None:
        name = self.func_name(fc)
        if name in self.program.functions:
            return
        ftype = fc.type
        f = Function(name, fc.spelling, *self.loc(fc)[:2], ret=self.types.of(fc.result_type),
                     static=fc.linkage == ci.LinkageKind.INTERNAL)
        try:
            f.variadic = ftype.kind == TK.FUNCTIONPROTO and ftype.is_function_variadic()
        except Exception:  # noqa: BLE001
            f.variadic = False
        f.end_line = fc.extent.end.line
        f.ret_var = Var(f"{name}$ret", "ret", f.ret, func=name)
        self.f = f
        self.fvars: dict = {}
        self.names: set = set()
        self.ntemp = 0
        self.breaks: list[int] = []
        self.continues: list[int] = []
        self.labels: dict[str, int] = {}
        self.case_blocks: dict = {}
        self.cur: int | None = self.new_block()
        body = None
        for ch in fc.get_children():
            if ch.kind == K.COMPOUND_STMT:
                body = ch
        self.addr_taken = self.scan_addr_taken(body) if body is not None else set()
        for i, p in enumerate(fc.get_arguments()):
            pt = self.types.of(p.type)
            usr = p.get_usr() or f"{name}#param{i}"
            pname = self.unique(p.spelling or f"arg{i}")
            if usr in self.addr_taken or pt.is_aggregate:
                incoming = Var(pname + ".in", "param", pt, func=name, loc=self.loc(p))
                incoming.index = i
                if pt.is_aggregate:  # by-value struct: the caller passes its address
                    incoming = Var(pname + ".in", "param", ptr_to(pt), func=name, loc=self.loc(p))
                    incoming.index = i
                local = Var(pname, "local", pt, func=name, mem=True, loc=self.loc(p))
                self.fvars[usr] = local
                addr = self.addr_of(local, (), self.loc(p))
                if pt.is_aggregate:
                    self.emit(Call(self.loc(p), None, FuncRef("__fixpoint_struct_copy"), [addr, incoming],
                                   "__fixpoint_struct_copy"))
                else:
                    self.emit(Store(self.loc(p), addr, incoming, cell=(local,)))
                f.params.append(incoming)
            else:
                v = Var(pname, "param", pt, func=name, loc=self.loc(p))
                v.index = i
                self.fvars[usr] = v
                f.params.append(v)
        if body is not None:
            self.stmt(body)
        if self.cur is not None:
            value = Const(0, f.ret) if fc.spelling == "main" else None
            self.terminate(Return(self.loc(fc), value))
        f.compute_preds()
        self.program.functions[name] = f
        self.lowered += 1
        self.f = None

    def scan_addr_taken(self, body: ci.Cursor) -> set:
        taken = set()
        for c in body.walk_preorder():
            if c.kind == K.UNARY_OPERATOR and clangx.unop(c) == "&":
                kids = list(c.get_children())
                if not kids:
                    continue
                op = strip(kids[0])
                if op.kind == K.DECL_REF_EXPR and op.referenced is not None and op.referenced.kind in (
                        K.VAR_DECL, K.PARM_DECL):
                    taken.add(op.referenced.get_usr())
        return taken

    def unique(self, name: str) -> str:
        base, n = name, 1
        while name in self.names:
            name = f"{base}.{n}"
            n += 1
        self.names.add(name)
        return name

    # ----------------------------------------------------------------- blocks and emission
    def new_block(self) -> int:
        b = Block(len(self.f.blocks))
        self.f.blocks.append(b)
        return b.id

    def start(self, bid: int) -> None:
        self.cur = bid

    def emit(self, ins) -> None:
        if self.cur is None:
            self.cur = self.new_block()  # unreachable code after a jump
        self.f.blocks[self.cur].instrs.append(ins)
        d = ins.defs()
        if d is not None and d.kind == "temp":
            self.f.defs[d] = ins

    def terminate(self, term) -> None:
        if self.cur is None:
            self.cur = self.new_block()
        self.f.blocks[self.cur].term = term
        self.cur = None

    def jump(self, target: int, loc=None) -> None:
        if self.cur is not None:
            self.terminate(Jump(loc or ("", 0, 0), target))

    def temp(self, t: CType) -> Var:
        self.ntemp += 1
        return Var(f"t{self.ntemp}", "temp", t, func=self.f.name)

    def local(self, prefix: str, t: CType) -> Var:
        self.ntemp += 1
        return Var(f"{prefix}{self.ntemp}", "local", t, func=self.f.name)

    def addr_of(self, v: Var, path: tuple, loc) -> Var:
        t = self.temp(ptr_to(v.ctype))
        cell = (v, *path)
        self.emit(AddrOf(loc, t, v, path, cell=cell))
        self.f.acell[t] = cell
        return t

    def havoc(self, t: CType, loc, why: str) -> Var:
        v = self.temp(t)
        self.emit(Havoc(loc, v, why))
        self.f.havocs += 1
        return v

    # ----------------------------------------------------------------- statements
    def stmt(self, c: ci.Cursor) -> None:
        k = c.kind
        loc = self.loc(c)
        if k == K.COMPOUND_STMT:
            for ch in c.get_children():
                self.stmt(ch)
        elif k == K.DECL_STMT:
            for d in c.get_children():
                if d.kind == K.VAR_DECL:
                    self.local_decl(d)
        elif k == K.IF_STMT:
            kids = list(c.get_children())
            then_b, end = self.new_block(), self.new_block()
            else_b = self.new_block() if len(kids) > 2 else end
            self.cond(kids[0], then_b, else_b)
            self.start(then_b)
            self.stmt(kids[1])
            self.jump(end, loc)
            if len(kids) > 2:
                self.start(else_b)
                self.stmt(kids[2])
                self.jump(end, loc)
            self.start(end)
        elif k == K.WHILE_STMT:
            kids = list(c.get_children())
            head, body, end = self.new_block(), self.new_block(), self.new_block()
            self.jump(head, loc)
            self.start(head)
            self.cond(kids[0], body, end)
            self.loop_body(kids[-1], body, end, head)
            self.start(end)
        elif k == K.DO_STMT:
            kids = list(c.get_children())
            body, test, end = self.new_block(), self.new_block(), self.new_block()
            self.jump(body, loc)
            self.loop_body(kids[0], body, end, test)
            self.start(test)
            self.cond(kids[1], body, end)
            self.start(end)
        elif k == K.FOR_STMT:
            init, cond, inc, body_c = self.for_parts(c)
            if init is not None:
                self.stmt(init)
            head, body, step, end = self.new_block(), self.new_block(), self.new_block(), self.new_block()
            self.jump(head, loc)
            self.start(head)
            if cond is not None:
                self.cond(cond, body, end)
            else:
                self.jump(body, loc)
            self.loop_body(body_c, body, end, step)
            self.start(step)
            if inc is not None:
                self.expr(inc)
            self.jump(head, loc)
            self.start(end)
        elif k == K.SWITCH_STMT:
            self.switch(c)
        elif k in (K.CASE_STMT, K.DEFAULT_STMT):
            target = self.case_blocks.get(c.hash)
            kids = list(c.get_children())
            if target is not None:
                self.jump(target, loc)
                self.start(target)
            if kids:
                self.stmt(kids[-1])
        elif k == K.BREAK_STMT:
            if self.breaks:
                self.jump(self.breaks[-1], loc)
                self.cur = None
        elif k == K.CONTINUE_STMT:
            if self.continues:
                self.jump(self.continues[-1], loc)
                self.cur = None
        elif k == K.RETURN_STMT:
            kids = list(c.get_children())
            value = None
            if kids:
                value = self.convert(self.expr(kids[0]), self.ct(kids[0]), self.f.ret, loc)
            self.terminate(Return(loc, value))
        elif k == K.GOTO_STMT:
            label = next((ch.spelling for ch in c.get_children() if ch.kind == K.LABEL_REF), None)
            if label is not None:
                self.jump(self.label_block(label), loc)
                self.cur = None
        elif k == K.LABEL_STMT:
            b = self.label_block(c.spelling)
            self.jump(b, loc)
            self.start(b)
            for ch in c.get_children():
                if ch.kind != K.LABEL_REF:
                    self.stmt(ch)
        elif k in (K.NULL_STMT, K.MS_ASM_STMT, K.ASM_STMT, K.TYPEDEF_DECL, K.STRUCT_DECL,
                   K.UNION_DECL, K.ENUM_DECL):
            pass
        elif k == K.INDIRECT_GOTO_STMT:
            self.terminate(Halt(loc))
        elif k.is_expression():
            self.expr(c)
        else:
            for ch in c.get_children():
                self.stmt(ch)

    def loop_body(self, body_c, body: int, brk: int, cont: int) -> None:
        self.start(body)
        self.breaks.append(brk)
        self.continues.append(cont)
        if body_c is not None:
            self.stmt(body_c)
        self.breaks.pop()
        self.continues.pop()
        self.jump(cont)

    def label_block(self, name: str) -> int:
        if name not in self.labels:
            self.labels[name] = self.new_block()
        return self.labels[name]

    def local_decl(self, d: ci.Cursor) -> None:
        if d.storage_class in (ci.StorageClass.STATIC, ci.StorageClass.EXTERN):
            v = self.global_var(d)
            init = clangx.var_initializer(d)
            if d.storage_class == ci.StorageClass.STATIC and init is not None and v not in self.program.ginit_seen:
                self.program.ginit_seen.add(v)
                self.lower_global_init(v, init)
            return
        t = self.types.of(d.type)
        usr = d.get_usr() or f"{self.f.name}:{d.spelling}:{d.location.offset}"
        mem = usr in self.addr_taken or t.is_aggregate or t.kind == "other"
        v = Var(self.unique(d.spelling or "anon"), "local", t, func=self.f.name, mem=mem, loc=self.loc(d))
        self.fvars[usr] = v
        init = clangx.var_initializer(d)
        if init is None:
            return
        loc = self.loc(d)
        if mem:
            self.init_into(self.addr_of(v, (), loc), t, init)
        else:
            self.emit(Assign(loc, v, self.convert(self.expr(init), self.ct(init), t, loc)))

    def for_parts(self, c: ci.Cursor):
        kids = list(c.get_children())
        if not kids:
            return None, None, None, None
        body, rest = kids[-1], kids[:-1]
        semis: list[int] = []
        depth, lpar, rpar = 0, None, None
        for t in c.get_tokens():
            s = t.spelling
            if s == "(":
                depth += 1
                if lpar is None:
                    lpar = t.extent.start.offset
            elif s == ")":
                depth -= 1
                if depth == 0 and lpar is not None:
                    rpar = t.extent.start.offset
                    break
            elif s == ";" and depth == 1:
                semis.append(t.extent.start.offset)
        init = cond = inc = None
        if len(semis) == 2 and rpar is not None and body.extent.start.offset > rpar:
            for ch in rest:
                off = ch.extent.start.offset
                if off < semis[0]:
                    init = ch
                elif off < semis[1]:
                    cond = ch
                elif off < rpar:
                    inc = ch
            return init, cond, inc, body

        def is_init(x):
            return x.kind == K.DECL_STMT or (x.kind == K.BINARY_OPERATOR and clangx.binop(x) in ("=", ","))

        def is_inc(x):
            return (x.kind == K.UNARY_OPERATOR and clangx.unop(x) in ("pre++", "pre--", "post++", "post--")) or \
                x.kind == K.COMPOUND_ASSIGNMENT_OPERATOR

        if len(rest) == 3:
            init, cond, inc = rest
        elif len(rest) == 2:
            a, b = rest
            if is_init(a):
                init = a
                if is_inc(b):
                    inc = b
                else:
                    cond = b
            else:
                cond, inc = a, b
        elif len(rest) == 1:
            x = rest[0]
            if is_init(x):
                init = x
            elif is_inc(x):
                inc = x
            else:
                cond = x
        return init, cond, inc, body

    def switch(self, c: ci.Cursor) -> None:
        kids = list(c.get_children())
        loc = self.loc(c)
        if len(kids) < 2:
            return
        cond_c, body = kids[0], kids[-1]
        value = self.expr(cond_c)
        end = self.new_block()
        cases: list = []
        default = None

        def collect(node):
            nonlocal default
            for ch in node.get_children():
                if ch.kind == K.SWITCH_STMT:
                    continue
                if ch.kind == K.CASE_STMT:
                    cases.append(ch)
                elif ch.kind == K.DEFAULT_STMT:
                    default = ch
                collect(ch)

        collect(body)
        saved = self.case_blocks
        self.case_blocks = dict(saved)
        for cs in cases + ([default] if default is not None else []):
            self.case_blocks[cs.hash] = self.new_block()
        for cs in cases:
            ck = list(cs.get_children())
            lo = clangx.evaluate_int(ck[0]) if ck else None
            hi = clangx.evaluate_int(ck[1]) if len(ck) == 3 else None
            nxt = self.new_block()
            if lo is None:
                self.jump(self.case_blocks[cs.hash], loc)
                self.start(nxt)
                continue
            t = self.temp(INT)
            if hi is None:
                self.emit(BinOp(loc, t, "==", value, Const(lo, self.ct(cond_c))))
                self.terminate(Branch(loc, t, self.case_blocks[cs.hash], nxt))
            else:
                mid = self.new_block()
                self.emit(BinOp(loc, t, ">=", value, Const(lo, self.ct(cond_c))))
                self.terminate(Branch(loc, t, mid, nxt))
                self.start(mid)
                t2 = self.temp(INT)
                self.emit(BinOp(loc, t2, "<=", value, Const(hi, self.ct(cond_c))))
                self.terminate(Branch(loc, t2, self.case_blocks[cs.hash], nxt))
            self.start(nxt)
        self.jump(self.case_blocks[default.hash] if default is not None else end, loc)
        self.breaks.append(end)
        self.cur = None
        self.stmt(body)
        self.breaks.pop()
        self.jump(end, loc)
        self.case_blocks = saved
        self.start(end)

    def cond(self, c: ci.Cursor, t: int, f: int) -> None:
        """Lowers a condition into branches, keeping short-circuit structure for edge refinement."""
        c = strip(c)
        loc = self.loc(c)
        value = clangx.evaluate_int(c) if not has_side_effects(c) else None
        if value is not None:
            self.jump(t if value else f, loc)
            self.cur = None
            return
        k = c.kind
        if k == K.BINARY_OPERATOR:
            op = clangx.binop(c)
            kids = list(c.get_children())
            if op == "&&":
                mid = self.new_block()
                self.cond(kids[0], mid, f)
                self.start(mid)
                self.cond(kids[1], t, f)
                return
            if op == "||":
                mid = self.new_block()
                self.cond(kids[0], t, mid)
                self.start(mid)
                self.cond(kids[1], t, f)
                return
            if op == ",":
                self.expr(kids[0])
                self.cond(kids[1], t, f)
                return
        if k == K.UNARY_OPERATOR and clangx.unop(c) == "!":
            self.cond(list(c.get_children())[0], f, t)
            return
        if k == K.CALL_EXPR and self.callee_name(c) in _PASSTHROUGH_BUILTINS:
            args = list(c.get_arguments())
            if args:
                self.cond(args[0], t, f)
                return
        v = self.expr(c)
        if isinstance(v, Const):
            self.jump(t if v.value else f, loc)
            self.cur = None
            return
        if isinstance(v, FuncRef):
            self.jump(t, loc)
            self.cur = None
            return
        self.terminate(Branch(loc, v, t, f))

    # ----------------------------------------------------------------- expressions
    def expr(self, c: ci.Cursor):
        k = c.kind
        loc = self.loc(c)
        if k in (K.INTEGER_LITERAL, K.CHARACTER_LITERAL):
            v = clangx.evaluate_int(c)
            return Const(v if v is not None else 0, self.ct(c))
        if k == K.FLOATING_LITERAL:
            return Const(0, self.ct(c))
        if k == K.STRING_LITERAL:
            return self.addr_of(self.string_obj(c), (), loc)
        if k == K.PAREN_EXPR:
            kids = list(c.get_children())
            return self.expr(kids[0]) if kids else Const(0)
        if k == K.UNEXPOSED_EXPR:
            return self.unexposed(c)
        if k == K.CSTYLE_CAST_EXPR:
            kids = [ch for ch in c.get_children() if ch.kind != K.TYPE_REF]
            if not kids:
                return self.havoc(self.ct(c), loc, "cast")
            inner = kids[-1]
            if inner.kind == K.INIT_LIST_EXPR:
                return self.compound(c, inner)
            return self.convert(self.expr(inner), self.ct(inner), self.ct(c), loc)
        if k == K.DECL_REF_EXPR:
            return self.declref(c)
        if k in (K.BINARY_OPERATOR, K.UNARY_OPERATOR, K.CXX_UNARY_EXPR, K.CONDITIONAL_OPERATOR):
            ct = self.ct(c)
            if ct.is_int and not has_side_effects(c):
                v = clangx.evaluate_int(c)
                if v is not None:
                    return Const(wrap_int(v, ct), ct)
        if k == K.UNARY_OPERATOR:
            return self.unary(c)
        if k == K.CXX_UNARY_EXPR:
            v = clangx.evaluate_int(c)
            return Const(v, SIZE_T) if v is not None else self.havoc(SIZE_T, loc, "sizeof")
        if k == K.BINARY_OPERATOR:
            return self.binary(c)
        if k == K.COMPOUND_ASSIGNMENT_OPERATOR:
            return self.compound_assign(c)
        if k == K.CONDITIONAL_OPERATOR:
            return self.conditional(c)
        if k == K.CALL_EXPR:
            return self.call(c)
        if k == K.MEMBER_REF_EXPR:
            return self.load_value(self.member_addr(c), self.ct(c), loc)
        if k == K.ARRAY_SUBSCRIPT_EXPR:
            return self.load_value(self.subscript_addr(c), self.ct(c), loc)
        if k.name == "StmtExpr":
            return self.stmt_expr(c)
        if k == K.COMPOUND_LITERAL_EXPR:
            kids = [ch for ch in c.get_children() if ch.kind != K.TYPE_REF]
            return self.compound(c, kids[-1]) if kids else self.havoc(self.ct(c), loc, "literal")
        if k == K.INIT_LIST_EXPR:
            return self.compound(c, c)
        if k in (K.GNU_NULL_EXPR, K.CXX_NULL_PTR_LITERAL_EXPR):
            return Const(0, self.ct(c))
        if not has_side_effects(c):
            v = clangx.evaluate_int(c)
            if v is not None:
                return Const(v, self.ct(c))
        for ch in c.get_children():
            if ch.kind.is_expression():
                self.expr(ch)
        return self.havoc(self.ct(c), loc, k.name)

    def unexposed(self, c: ci.Cursor):
        kids = list(c.get_children())
        loc = self.loc(c)
        if not kids:
            v = clangx.evaluate_int(c)
            return Const(v if v is not None else 0, self.ct(c))
        if len(kids) == 1:
            inner = kids[0]
            return self.convert(self.expr(inner), self.ct(inner), self.ct(c), loc)
        if len(kids) == 4:  # GNU "a ?: b"
            ct = self.ct(c)
            res = self.local("$cond", ct)
            a = self.expr(kids[0])
            tb, fb, end = self.new_block(), self.new_block(), self.new_block()
            if isinstance(a, Const):
                self.jump(tb if a.value else fb, loc)
            else:
                self.terminate(Branch(loc, a, tb, fb))
            self.start(tb)
            self.emit(Assign(loc, res, a))
            self.jump(end, loc)
            self.start(fb)
            self.emit(Assign(loc, res, self.expr(kids[3])))
            self.jump(end, loc)
            self.start(end)
            return res
        for ch in kids[:-1]:
            if ch.kind.is_expression():
                self.expr(ch)
        return self.expr(kids[-1])

    def convert(self, v, frm: CType | None, to: CType | None, loc):
        if isinstance(v, FuncRef) or frm is None or to is None:
            return v
        if to.kind == "int":
            if to.name == "_Bool" and frm.name != "_Bool":
                if isinstance(v, Const):
                    return Const(1 if v.value else 0, to)
                t = self.temp(to)
                self.emit(BinOp(loc, t, "!=", v, Const(0, frm if frm.kind != "void" else INT)))
                return t
            if frm.kind == "int":
                if (frm.bits, frm.signed) == (to.bits, to.signed):
                    return v
                if isinstance(v, Const):
                    return Const(wrap_int(v.value, to), to)
                t = self.temp(to)
                self.emit(Assign(loc, t, v))
                self.f.conv[t] = v
                vc = self.f.value_cell(v)
                if vc is not None:
                    self.f.vcell[t] = vc
                return t
            if frm.kind == "float":
                return Const(int(v.value), to) if isinstance(v, Const) else self.havoc(to, loc, "float")
            if isinstance(v, Const):
                return Const(v.value, to)
            return v
        if to.kind == "ptr" and isinstance(v, Const):
            return Const(v.value, to)
        return v

    def declref(self, c: ci.Cursor):
        ref = c.referenced
        loc = self.loc(c)
        if ref is None:
            return self.havoc(self.ct(c), loc, "unresolved")
        rk = ref.kind
        if rk == K.FUNCTION_DECL:
            return FuncRef(self.func_name(ref))
        if rk == K.ENUM_CONSTANT_DECL:
            return Const(ref.enum_value, self.ct(c))
        if rk in (K.VAR_DECL, K.PARM_DECL):
            v = self.var_for(ref)
            if v.mem:
                if v.ctype.is_aggregate or v.ctype.kind == "func":
                    return self.addr_of(v, (), loc)
                return self.load_value(self.addr_of(v, (), loc), v.ctype, loc)
            return v
        return self.havoc(self.ct(c), loc, rk.name)

    def var_for(self, ref: ci.Cursor) -> Var:
        usr = ref.get_usr()
        v = self.fvars.get(usr)
        if v is not None:
            return v
        parent = ref.semantic_parent
        if ref.kind == K.VAR_DECL and (parent is None or parent.kind == K.TRANSLATION_UNIT or ref.storage_class in (
                ci.StorageClass.STATIC, ci.StorageClass.EXTERN)):
            return self.global_var(ref)
        t = self.types.of(ref.type)
        v = Var(self.unique(ref.spelling or "anon"), "local", t, func=self.f.name if self.f else None,
                mem=t.is_aggregate or usr in getattr(self, "addr_taken", set()))
        self.fvars[usr] = v
        return v

    def load_value(self, addr, ctype: CType, loc):
        if ctype.is_aggregate or ctype.kind == "func":
            return addr
        t = self.temp(ctype)
        cell = self.f.deref_cell(addr)
        self.emit(Load(loc, t, addr, cell=cell))
        if cell is not None:
            self.f.vcell[t] = cell
        return t

    def member_addr(self, c: ci.Cursor):
        kids = list(c.get_children())
        loc = self.loc(c)
        fname = c.spelling or (c.referenced.spelling if c.referenced is not None else "?")
        if not kids:
            return self.havoc(ptr_to(self.ct(c)), loc, "member")
        base = kids[0]
        bt = self.types.of(base.type)
        if bt.kind == "ptr":
            base_v = self.expr(base)
            rec = bt.elem
        else:
            lv = self.lvalue(base)
            base_v = lv.addr if isinstance(lv, LMem) else self.havoc(ptr_to(bt), loc, "member-of-register")
            rec = bt
        if rec is not None and rec.kind == "union":
            fname = "<u>"
        t = self.temp(ptr_to(self.ct(c)))
        bc = self.f.deref_cell(base_v)
        cell = bc + (fname,) if bc is not None and len(bc) < 7 else None
        self.emit(FieldAddr(loc, t, base_v, fname, cell=cell))
        if cell is not None:
            self.f.acell[t] = cell
        return t

    def subscript_addr(self, c: ci.Cursor):
        kids = list(c.get_children())
        loc = self.loc(c)
        if len(kids) < 2:
            return self.havoc(ptr_to(self.ct(c)), loc, "subscript")
        base, idx = kids[0], kids[1]
        bv, iv = self.expr(base), self.expr(idx)
        if self.types.of(base.type).kind == "int" and self.types.of(idx.type).kind in ("ptr", "array"):
            bv, iv = iv, bv
        t = self.temp(ptr_to(self.ct(c)))
        cell = self.f.deref_cell(bv)
        self.emit(IndexAddr(loc, t, bv, iv, cell=cell))
        if cell is not None:
            self.f.acell[t] = cell
        return t

    def lvalue(self, c: ci.Cursor):
        c = strip(c)
        k = c.kind
        loc = self.loc(c)
        if k == K.DECL_REF_EXPR:
            ref = c.referenced
            if ref is not None and ref.kind in (K.VAR_DECL, K.PARM_DECL):
                v = self.var_for(ref)
                if not v.mem:
                    return LReg(v)
                return LMem(self.addr_of(v, (), loc), v.ctype)
            return LMem(self.havoc(ptr_to(self.ct(c)), loc, "lvalue"), self.ct(c))
        if k == K.UNARY_OPERATOR and clangx.unop(c) == "*":
            kids = list(c.get_children())
            return LMem(self.expr(kids[0]), self.ct(c))
        if k == K.MEMBER_REF_EXPR:
            return LMem(self.member_addr(c), self.ct(c))
        if k == K.ARRAY_SUBSCRIPT_EXPR:
            return LMem(self.subscript_addr(c), self.ct(c))
        if k == K.CSTYLE_CAST_EXPR:
            kids = [ch for ch in c.get_children() if ch.kind != K.TYPE_REF]
            if kids:
                return self.lvalue(kids[-1])
        ct = self.ct(c)
        v = self.expr(c)
        if ct.is_aggregate and isinstance(v, Var):
            return LMem(v, ct)
        return LMem(self.havoc(ptr_to(ct), loc, "lvalue"), ct)

    def read(self, lv, loc):
        if isinstance(lv, LReg):
            return lv.var
        return self.load_value(lv.addr, lv.ctype, loc)

    def write(self, lv, value, vtype: CType, loc) -> None:
        if isinstance(lv, LReg):
            self.emit(Assign(loc, lv.var, self.convert(value, vtype, lv.var.ctype, loc)))
        elif lv.ctype.is_aggregate:
            self.emit(Call(loc, None, FuncRef("__fixpoint_struct_copy"), [lv.addr, value], "__fixpoint_struct_copy"))
        else:
            self.emit(Store(loc, lv.addr, self.convert(value, vtype, lv.ctype, loc), cell=self.f.deref_cell(lv.addr)))

    def unary(self, c: ci.Cursor):
        op = clangx.unop(c)
        kids = list(c.get_children())
        loc = self.loc(c)
        if not kids:
            return self.havoc(self.ct(c), loc, "unary")
        ch = kids[0]
        if op == "&":
            inner = strip(ch)
            if inner.kind == K.DECL_REF_EXPR and inner.referenced is not None and \
                    inner.referenced.kind == K.FUNCTION_DECL:
                return FuncRef(self.func_name(inner.referenced))
            lv = self.lvalue(ch)
            if isinstance(lv, LReg):
                return self.havoc(ptr_to(lv.var.ctype), loc, "addr-of-register")
            return lv.addr
        if op == "*":
            p = self.expr(ch)
            ct = self.ct(c)
            if ct.kind == "func" or isinstance(p, FuncRef):
                return p
            return self.load_value(p, ct, loc)
        if op in ("pre++", "pre--", "post++", "post--"):
            lv = self.lvalue(ch)
            ct = self.ct(ch)
            old = self.read(lv, loc)
            if isinstance(lv, LReg) and op.startswith("post"):
                copy = self.temp(ct)
                self.emit(Assign(loc, copy, old))
                old = copy
            new = self.temp(ct)
            self.emit(BinOp(loc, new, "+" if "++" in op else "-", old, Const(1, INT if ct.kind == "ptr" else ct)))
            self.write(lv, new, ct, loc)
            return new if op.startswith("pre") else old
        if op in ("-", "~", "!"):
            v = self.expr(ch)
            ct = self.ct(c)
            if isinstance(v, Const):
                return Const(wrap_int({"-": -v.value, "~": ~v.value, "!": int(not v.value)}[op], ct), ct)
            t = self.temp(ct)
            self.emit(UnOp(loc, t, op, v))
            return t
        if op in ("+", "__extension__"):
            return self.expr(ch)
        return self.havoc(self.ct(c), loc, op or "unary")

    def binary(self, c: ci.Cursor):
        op = clangx.binop(c)
        kids = list(c.get_children())
        loc = self.loc(c)
        if len(kids) < 2 or op is None:
            return self.havoc(self.ct(c), loc, "binary")
        lhs, rhs = kids[0], kids[1]
        if op == "=":
            lv = self.lvalue(lhs)
            v = self.expr(rhs)
            self.write(lv, v, self.ct(rhs), loc)
            return v
        if op in ("&&", "||"):
            res = self.local("$sc", INT)
            tb, fb, end = self.new_block(), self.new_block(), self.new_block()
            self.cond(c, tb, fb)
            self.start(tb)
            self.emit(Assign(loc, res, Const(1)))
            self.jump(end, loc)
            self.start(fb)
            self.emit(Assign(loc, res, Const(0)))
            self.jump(end, loc)
            self.start(end)
            return res
        if op == ",":
            self.expr(lhs)
            return self.expr(rhs)
        a, b = self.expr(lhs), self.expr(rhs)
        ct = self.ct(c)
        if isinstance(a, Const) and isinstance(b, Const):
            r = fold(op, a.value, b.value, ct if ct.is_int else INT)
            if r is not None:
                return Const(r, ct)
        t = self.temp(ct)
        self.emit(BinOp(loc, t, op, a, b))
        return t

    def compound_assign(self, c: ci.Cursor):
        op = (clangx.binop(c) or "+=")[:-1]
        kids = list(c.get_children())
        loc = self.loc(c)
        lv = self.lvalue(kids[0])
        ct = self.ct(kids[0])
        old = self.read(lv, loc)
        r = self.expr(kids[1])
        t = self.temp(ct)
        self.emit(BinOp(loc, t, op, old, r))
        self.write(lv, t, ct, loc)
        return t

    def conditional(self, c: ci.Cursor):
        kids = list(c.get_children())
        loc = self.loc(c)
        if len(kids) != 3:
            return self.havoc(self.ct(c), loc, "conditional")
        cond_c, a_c, b_c = kids
        ct = self.ct(c)
        v = clangx.evaluate_int(cond_c) if not has_side_effects(cond_c) else None
        if v is not None:
            return self.expr(a_c if v else b_c)
        res = self.local("$cond", ct if not ct.is_aggregate else ptr_to(ct))
        tb, fb, end = self.new_block(), self.new_block(), self.new_block()
        self.cond(cond_c, tb, fb)
        for blk, arm in ((tb, a_c), (fb, b_c)):
            self.start(blk)
            val = self.expr(arm)
            if ct.kind != "void":
                self.emit(Assign(loc, res, self.convert(val, self.ct(arm), ct, loc)))
            self.jump(end, loc)
        self.start(end)
        return res

    def callee_name(self, c: ci.Cursor) -> str | None:
        ref = c.referenced
        if ref is not None and ref.kind == K.FUNCTION_DECL:
            return self.func_name(ref)
        return None

    def call(self, c: ci.Cursor):
        loc = self.loc(c)
        name = self.callee_name(c)
        args_c = list(c.get_arguments())
        if name in _PASSTHROUGH_BUILTINS:
            return self.expr(args_c[0]) if args_c else Const(0)
        if name == "__builtin_constant_p":
            return Const(0, INT)
        if name in ("__builtin_object_size", "__builtin_dynamic_object_size"):
            return self.havoc(SIZE_T, loc, name)
        if name in ("__builtin_unreachable", "__builtin_trap"):
            self.terminate(Halt(loc))
            return Const(0)
        if name is not None:
            callee = FuncRef(name)
        else:
            kids = list(c.get_children())
            callee = self.expr(kids[0]) if kids else self.havoc(VOID, loc, "callee")
            if isinstance(callee, FuncRef):
                name = callee.name
        args, texts = [], []
        for a in args_c:
            args.append(self.expr(a))
            texts.append(self.text(a))
        rt = self.ct(c)
        dst = self.temp(rt) if rt.kind != "void" else None
        self.emit(Call(loc, dst, callee, args, name or "", texts))
        if name in NORETURN:
            self.terminate(Halt(loc))
        return dst if dst is not None else Const(0)

    def stmt_expr(self, c: ci.Cursor):
        kids = list(c.get_children())
        stmts = list(kids[0].get_children()) if kids else []
        if not stmts:
            return Const(0)
        for s in stmts[:-1]:
            self.stmt(s)
        last = stmts[-1]
        if last.kind.is_expression():
            return self.expr(last)
        self.stmt(last)
        return Const(0)

    def compound(self, c: ci.Cursor, init: ci.Cursor):
        ct = self.ct(c)
        loc = self.loc(c)
        v = self.local("$lit", ct)
        v.mem = True
        addr = self.addr_of(v, (), loc)
        self.init_into(addr, ct, init)
        return addr if ct.is_aggregate else self.load_value(addr, ct, loc)

    def init_into(self, addr, ct: CType, init: ci.Cursor) -> None:
        loc = self.loc(init)
        while init.kind == K.UNEXPOSED_EXPR:
            kids = list(init.get_children())
            if len(kids) != 1 or kids[0].kind not in (K.INIT_LIST_EXPR, K.STRING_LITERAL, K.UNEXPOSED_EXPR):
                break
            init = kids[0]
        k = init.kind
        if k == K.INIT_LIST_EXPR:
            kids = list(init.get_children())
            if ct.kind in ("struct", "union"):
                fields = self.program.records.get(ct.name) or {}
                names = list(fields)
                pos = 0
                for kid in kids:
                    fname, val = None, kid
                    if kid.kind == K.UNEXPOSED_EXPR:
                        sub = list(kid.get_children())
                        if not sub:
                            pos += 1
                            continue
                        if sub[0].kind == K.MEMBER_REF:
                            fname, val = sub[0].spelling, sub[-1]
                            if fname in names:
                                pos = names.index(fname) + 1
                    if fname is None:
                        if pos >= len(names):
                            break
                        fname = names[pos]
                        pos += 1
                    ftype = fields.get(fname)
                    if ftype is None:
                        continue
                    key = "<u>" if ct.kind == "union" else fname
                    t = self.temp(ptr_to(ftype))
                    bc = self.f.deref_cell(addr)
                    cell = bc + (key,) if bc is not None else None
                    self.emit(FieldAddr(loc, t, addr, key, cell=cell))
                    if cell is not None:
                        self.f.acell[t] = cell
                    self.init_into(t, ftype, val)
            elif ct.kind == "array":
                elem = ct.elem or INT
                for i, kid in enumerate(kids):
                    val = kid
                    if kid.kind == K.UNEXPOSED_EXPR:
                        sub = list(kid.get_children())
                        if not sub:
                            continue
                        if len(sub) >= 2:
                            val = sub[-1]
                    t = self.temp(ptr_to(elem))
                    cell = self.f.deref_cell(addr)
                    self.emit(IndexAddr(loc, t, addr, Const(i, SIZE_T), cell=cell))
                    if cell is not None:
                        self.f.acell[t] = cell
                    self.init_into(t, elem, val)
            elif kids:
                self.init_into(addr, ct, kids[0])
            return
        if k == K.STRING_LITERAL and ct.kind == "array":
            src = self.addr_of(self.string_obj(init), (), loc)
            self.emit(Call(loc, None, FuncRef("__fixpoint_init_str"), [addr, src], "__fixpoint_init_str"))
            return
        if ct.is_aggregate:
            src = self.expr(init)
            self.emit(Call(loc, None, FuncRef("__fixpoint_struct_copy"), [addr, src], "__fixpoint_struct_copy"))
            return
        v = self.convert(self.expr(init), self.ct(init), ct, loc)
        self.emit(Store(loc, addr, v, cell=self.f.deref_cell(addr)))

    def string_obj(self, c: ci.Cursor) -> Var:
        t = self.types.of(c.type)
        n = literal_length(c.spelling)
        if n is None:
            n = (t.count - 1) if t.count else 0
        elem = t.elem if t.elem is not None else CType("int", 8, True, 1)
        esize = elem.size or 1
        key = (c.spelling, n, esize)
        v = self.strings.get(key)
        if v is None:
            st = CType("array", size=(n + 1) * esize, elem=elem, count=n + 1)
            v = Var(f".str{len(self.strings)}", "string", st, None, mem=True)
            v.init_str = c.spelling
            self.strings[key] = v
        return v


_ESCAPE = re.compile(r"\\(x[0-9A-Fa-f]+|[0-7]{1,3}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)", re.S)


def literal_length(spelling: str) -> int | None:
    """Character count of a C string literal (sequence), e.g. '"ab\\n"' -> 3, 'L"x" "y"' -> 2."""
    parts = re.findall(r'(?:u8|u|U|L)?"((?:\\.|[^"\\])*)"', spelling or "", re.S)
    if not parts:
        return None
    return sum(len(_ESCAPE.sub("?", p)) for p in parts)


def norm(path: str) -> str:
    return os.path.abspath(path)


def strip(c: ci.Cursor) -> ci.Cursor:
    while c.kind in _WRAPPERS:
        kids = list(c.get_children())
        if len(kids) != 1:
            break
        c = kids[0]
    return c


def has_side_effects(c: ci.Cursor) -> bool:
    for n in c.walk_preorder():
        k = n.kind
        if k in (K.CALL_EXPR, K.COMPOUND_ASSIGNMENT_OPERATOR) or k.name == "StmtExpr":
            return True
        if k == K.BINARY_OPERATOR and clangx.binop(n) == "=":
            return True
        if k == K.UNARY_OPERATOR and clangx.unop(n) in ("pre++", "pre--", "post++", "post--"):
            return True
    return False
