"""Fixpoint's intermediate representation: C functions lowered to basic blocks of three-address instructions.

Values live either in *registers* (scalar locals and parameters whose address is never taken, plus temporaries)
or in *memory* (globals, arrays, structs and address-taken locals), which is reached only through Load/Store on
an address. Every Load/Store carries the access path ("cell") it touches when one can be derived syntactically,
for example ``(p, '*', 'len')`` for ``p->len``; analyses use cells for flow-sensitive facts about memory.
"""

from __future__ import annotations

from dataclasses import dataclass, field

Loc = tuple[str, int, int]  # file, line, column
NOLOC: Loc = ("", 0, 0)


@dataclass(frozen=True)
class CType:
    kind: str  # int, ptr, array, struct, union, func, void, float, other
    bits: int = 0
    signed: bool = False
    size: int | None = None  # bytes
    elem: CType | None = None  # pointee (ptr) or element (array)
    count: int | None = None  # array element count
    name: str = ""  # record name, e.g. "struct file_operations"

    @property
    def is_int(self) -> bool:
        return self.kind == "int"

    @property
    def is_ptr(self) -> bool:
        return self.kind == "ptr"

    @property
    def is_aggregate(self) -> bool:
        return self.kind in ("array", "struct", "union")

    def min_value(self) -> int:
        return -(1 << (self.bits - 1)) if self.signed else 0

    def max_value(self) -> int:
        return (1 << (self.bits - 1)) - 1 if self.signed else (1 << self.bits) - 1

    def __str__(self) -> str:  # pragma: no cover - debugging aid
        if self.kind == "int":
            return f"{'i' if self.signed else 'u'}{self.bits}"
        if self.kind == "ptr":
            return f"{self.elem}*"
        if self.kind == "array":
            return f"{self.elem}[{self.count}]"
        return self.name or self.kind


INT = CType("int", 32, True, 4)
UINT = CType("int", 32, False, 4)
LONG = CType("int", 64, True, 8)
SIZE_T = CType("int", 64, False, 8)
CHAR = CType("int", 8, True, 1)
BOOL = CType("int", 8, False, 1)
VOID = CType("void")
VOIDP = CType("ptr", 64, False, 8, elem=VOID)


class Var:
    """A named storage location. ``mem`` is True when the variable lives in memory (see module docstring)."""

    __slots__ = ("name", "kind", "ctype", "func", "mem", "loc", "init_str", "index")

    def __init__(self, name: str, kind: str, ctype: CType, func: str | None = None, mem: bool = False,
                 loc: Loc = NOLOC):
        self.name = name
        self.kind = kind  # param, local, temp, global, string, ret
        self.ctype = ctype
        self.func = func
        self.mem = mem
        self.loc = loc
        self.init_str: str | None = None  # contents of string-literal objects
        self.index = -1  # parameter position

    @property
    def is_register(self) -> bool:
        return not self.mem

    def __repr__(self) -> str:
        return self.name


@dataclass(frozen=True)
class Const:
    value: int
    ctype: CType = INT

    def __repr__(self) -> str:
        return str(self.value)


@dataclass(frozen=True)
class FuncRef:
    name: str

    def __repr__(self) -> str:
        return f"@{self.name}"


Operand = Var | Const | FuncRef


@dataclass(eq=False)
class Instr:
    loc: Loc

    def uses(self) -> list[Operand]:
        return []

    def defs(self) -> Var | None:
        return getattr(self, "dst", None)


@dataclass(eq=False)
class Assign(Instr):
    dst: Var
    src: Operand

    def uses(self):
        return [self.src]

    def __repr__(self):
        return f"{self.dst} = {self.src}"


@dataclass(eq=False)
class BinOp(Instr):
    dst: Var
    op: str
    a: Operand
    b: Operand

    def uses(self):
        return [self.a, self.b]

    def __repr__(self):
        return f"{self.dst} = {self.a} {self.op} {self.b}"


@dataclass(eq=False)
class UnOp(Instr):
    dst: Var
    op: str
    a: Operand

    def uses(self):
        return [self.a]

    def __repr__(self):
        return f"{self.dst} = {self.op}{self.a}"


@dataclass(eq=False)
class AddrOf(Instr):
    dst: Var
    var: Var
    path: tuple = ()
    cell: tuple | None = None

    def __repr__(self):
        return f"{self.dst} = &{self.var}{''.join('.' + p for p in self.path)}"


@dataclass(eq=False)
class FieldAddr(Instr):
    dst: Var
    base: Operand
    field: str
    cell: tuple | None = None

    def uses(self):
        return [self.base]

    def __repr__(self):
        return f"{self.dst} = &{self.base}->{self.field}"


@dataclass(eq=False)
class IndexAddr(Instr):
    dst: Var
    base: Operand
    index: Operand
    cell: tuple | None = None

    def uses(self):
        return [self.base, self.index]

    def __repr__(self):
        return f"{self.dst} = &{self.base}[{self.index}]"


@dataclass(eq=False)
class Load(Instr):
    dst: Var
    addr: Operand
    cell: tuple | None = None

    def uses(self):
        return [self.addr]

    def __repr__(self):
        return f"{self.dst} = *{self.addr}"


@dataclass(eq=False)
class Store(Instr):
    addr: Operand
    src: Operand
    cell: tuple | None = None

    def uses(self):
        return [self.addr, self.src]

    def defs(self):
        return None

    def __repr__(self):
        return f"*{self.addr} = {self.src}"


@dataclass(eq=False)
class Call(Instr):
    dst: Var | None
    callee: Operand
    args: list
    name: str = ""  # callee name for direct calls
    arg_text: list = field(default_factory=list)  # source text of each argument, used by fix templates

    def uses(self):
        return [self.callee, *self.args]

    def __repr__(self):
        lhs = f"{self.dst} = " if self.dst is not None else ""
        return f"{lhs}{self.name or self.callee}({', '.join(map(repr, self.args))})"


@dataclass(eq=False)
class Havoc(Instr):
    """An unknown value: produced for constructs the lowering does not model."""

    dst: Var
    why: str = ""

    def __repr__(self):
        return f"{self.dst} = havoc({self.why})"


@dataclass(eq=False)
class Branch(Instr):
    cond: Operand
    t: int
    f: int

    def uses(self):
        return [self.cond]

    def defs(self):
        return None

    def __repr__(self):
        return f"br {self.cond} ? B{self.t} : B{self.f}"


@dataclass(eq=False)
class Jump(Instr):
    target: int

    def defs(self):
        return None

    def __repr__(self):
        return f"jmp B{self.target}"


@dataclass(eq=False)
class Return(Instr):
    value: Operand | None

    def uses(self):
        return [self.value] if self.value is not None else []

    def defs(self):
        return None

    def __repr__(self):
        return f"ret {self.value if self.value is not None else ''}".rstrip()


@dataclass(eq=False)
class Halt(Instr):
    """End of a path that never returns (exit, abort, BUG, panic, __builtin_unreachable)."""

    def defs(self):
        return None

    def __repr__(self):
        return "halt"


TERMINATORS = (Branch, Jump, Return, Halt)


@dataclass(eq=False)
class Block:
    id: int
    instrs: list = field(default_factory=list)
    term: Instr | None = None
    preds: list = field(default_factory=list)

    @property
    def succs(self) -> list[int]:
        t = self.term
        if isinstance(t, Branch):
            return [t.t, t.f] if t.t != t.f else [t.t]
        if isinstance(t, Jump):
            return [t.target]
        return []

    def all(self) -> list[Instr]:
        return self.instrs + ([self.term] if self.term is not None else [])


@dataclass(eq=False)
class Function:
    name: str  # unique: source name, or name@file for internal linkage
    display: str
    file: str
    line: int
    params: list[Var] = field(default_factory=list)
    ret: CType = VOID
    blocks: list[Block] = field(default_factory=list)
    ret_var: Var | None = None
    static: bool = False
    variadic: bool = False
    end_line: int = 0
    acell: dict = field(default_factory=dict)  # address temp -> cell it points to
    vcell: dict = field(default_factory=dict)  # temp -> cell whose content it holds
    conv: dict = field(default_factory=dict)  # conversion temp -> source operand
    defs: dict = field(default_factory=dict)  # temp -> defining instruction (temps are assigned once)
    havocs: int = 0

    def instructions(self):
        for b in self.blocks:
            for i, ins in enumerate(b.all()):
                yield b, i, ins

    def compute_preds(self) -> None:
        for b in self.blocks:
            b.preds = []
        for b in self.blocks:
            for s in b.succs:
                self.blocks[s].preds.append(b.id)

    def value_cell(self, op) -> tuple | None:
        """The memory cell (or register) whose content ``op`` holds."""
        if not isinstance(op, Var):
            return None
        if op.kind == "temp":
            return self.vcell.get(op)
        return (op,)

    def deref_cell(self, op) -> tuple | None:
        """The cell ``*op`` refers to, when ``op`` is a pointer value with a syntactic access path."""
        if not isinstance(op, Var):
            return None
        if op in self.acell:
            return self.acell[op]
        vc = self.value_cell(op)
        if vc is not None and len(vc) < 7:
            return vc + ("*",)
        return None

    def dump(self) -> str:  # pragma: no cover - debugging aid
        lines = [f"function {self.name}({', '.join(p.name for p in self.params)})"]
        for b in self.blocks:
            lines.append(f"  B{b.id}: preds={b.preds}")
            for ins in b.all():
                lines.append(f"    {ins!r}    ; {ins.loc[1]}")
        return "\n".join(lines)


@dataclass
class TUHealth:
    file: str
    variant: str = ""
    parsed: bool = True
    errors: list = field(default_factory=list)  # first few error diagnostics
    error_count: int = 0
    functions: int = 0
    havocs: int = 0
    seconds: float = 0.0
    fallback: bool = False  # parsed with the reduced "safe" flag set


@dataclass
class Program:
    functions: dict = field(default_factory=dict)  # name -> Function
    globals: dict = field(default_factory=dict)  # usr -> Var
    init: Function | None = None  # pseudo-function holding global initializers
    records: dict = field(default_factory=dict)  # record name -> {field: CType}
    unions: set = field(default_factory=set)
    prototypes: dict = field(default_factory=dict)  # external function name -> (param types, return type)
    heap_sizes: dict = field(default_factory=dict)  # allocation site -> constant size in bytes
    health: list = field(default_factory=list)
    root: str = ""
    variant: str = ""
    ginit: dict = field(default_factory=dict)  # scalar global -> constant initial value
    ginit_seen: set = field(default_factory=set)
    strings: dict = field(default_factory=dict)  # (literal, size) -> string object
    sites: dict = field(default_factory=dict)  # allocation site id -> (function, instruction)

    def new_init(self) -> Function:
        f = Function("__fixpoint_init__", "<global initializers>", "", 0, blocks=[Block(0)])
        self.init = f
        return f

    def all_functions(self):
        yield from self.functions.values()
        if self.init is not None:
            yield self.init

    def field_type(self, record: str, path: tuple) -> CType | None:
        """Type of ``record.path`` (fields only; '*' steps are not followed)."""
        t: CType | None = None
        name = record
        for step in path:
            fields = self.records.get(name)
            if not fields or step not in fields:
                return None
            t = fields[step]
            name = t.name if t.kind in ("struct", "union") else ""
        return t
