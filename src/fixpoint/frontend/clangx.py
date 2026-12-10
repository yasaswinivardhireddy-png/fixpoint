"""libclang access: a shared index, plus C API functions that the Python bindings do not expose.

The ``libclang`` wheel bundles the native library, so no LLVM install is needed. Set ``FIXPOINT_LIBCLANG`` to use a
specific ``libclang.so``/``libclang.dll`` instead.
"""

from __future__ import annotations

import ctypes
import functools
import os

from clang import cindex as ci

BINARY_OPS = {
    3: "*", 4: "/", 5: "%", 6: "+", 7: "-", 8: "<<", 9: ">>", 10: "<=>", 11: "<", 12: ">", 13: "<=", 14: ">=",
    15: "==", 16: "!=", 17: "&", 18: "^", 19: "|", 20: "&&", 21: "||", 22: "=", 23: "*=", 24: "/=", 25: "%=",
    26: "+=", 27: "-=", 28: "<<=", 29: ">>=", 30: "&=", 31: "^=", 32: "|=", 33: ",",
}
UNARY_OPS = {1: "post++", 2: "post--", 3: "pre++", 4: "pre--", 5: "&", 6: "*", 7: "+", 8: "-", 9: "~", 10: "!",
             11: "__real", 12: "__imag", 13: "__extension__"}

_CXEval_Int = 1


@functools.cache
def lib():
    path = os.environ.get("FIXPOINT_LIBCLANG")
    if path and not ci.Config.loaded:
        ci.Config.set_library_file(path)
    native = ci.conf.lib
    sigs = {
        "clang_getCursorBinaryOperatorKind": ([ci.Cursor], ctypes.c_int),
        "clang_getCursorUnaryOperatorKind": ([ci.Cursor], ctypes.c_int),
        "clang_Cursor_Evaluate": ([ci.Cursor], ctypes.c_void_p),
        "clang_EvalResult_getKind": ([ctypes.c_void_p], ctypes.c_int),
        "clang_EvalResult_isUnsignedInt": ([ctypes.c_void_p], ctypes.c_uint),
        "clang_EvalResult_getAsLongLong": ([ctypes.c_void_p], ctypes.c_longlong),
        "clang_EvalResult_getAsUnsigned": ([ctypes.c_void_p], ctypes.c_ulonglong),
        "clang_EvalResult_dispose": ([ctypes.c_void_p], None),
        "clang_Cursor_getVarDeclInitializer": ([ci.Cursor], ci.Cursor),
    }
    for name, (argtypes, restype) in sigs.items():
        fn = getattr(native, name)
        fn.argtypes = argtypes
        fn.restype = restype
    return native


@functools.cache
def index() -> ci.Index:
    lib()
    return ci.Index.create()


def binop(c: ci.Cursor) -> str | None:
    return BINARY_OPS.get(lib().clang_getCursorBinaryOperatorKind(c))


def unop(c: ci.Cursor) -> str | None:
    return UNARY_OPS.get(lib().clang_getCursorUnaryOperatorKind(c))


def evaluate_int(c: ci.Cursor) -> int | None:
    """The value of an integer constant expression (macros, sizeof, enumerators), or None."""
    native = lib()
    res = native.clang_Cursor_Evaluate(c)
    if not res:
        return None
    try:
        if native.clang_EvalResult_getKind(res) != _CXEval_Int:
            return None
        if native.clang_EvalResult_isUnsignedInt(res):
            return int(native.clang_EvalResult_getAsUnsigned(res))
        return int(native.clang_EvalResult_getAsLongLong(res))
    finally:
        native.clang_EvalResult_dispose(res)


def var_initializer(c: ci.Cursor) -> ci.Cursor | None:
    init = lib().clang_Cursor_getVarDeclInitializer(c)
    if init is None or init.kind.is_invalid():
        return None
    init._tu = c._tu  # cursors made outside the bindings' errcheck lack the back-reference to their TU
    return init
