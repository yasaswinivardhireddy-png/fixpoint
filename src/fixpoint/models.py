"""Semantics of library and kernel functions that the analyses need but cannot see the bodies of."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Alloc:
    size: tuple = (0,)  # argument indexes multiplied together to get the size in bytes
    family: str = "malloc"
    managed: bool = False  # freed automatically (devm_*, alloca): never a leak
    can_fail: bool = True
    stack: bool = False


ALLOCATORS: dict[str, Alloc] = {
    "malloc": Alloc((0,)), "calloc": Alloc((0, 1)), "realloc": Alloc((1,)), "reallocarray": Alloc((1, 2)),
    "aligned_alloc": Alloc((1,)), "memalign": Alloc((1,)), "valloc": Alloc((0,)), "strdup": Alloc(()),
    "strndup": Alloc(()), "wcsdup": Alloc(()),
    "kmalloc": Alloc((0,), "kmalloc"), "kzalloc": Alloc((0,), "kmalloc"), "kcalloc": Alloc((0, 1), "kmalloc"),
    "kmalloc_array": Alloc((0, 1), "kmalloc"), "krealloc": Alloc((1,), "kmalloc"),
    "kstrdup": Alloc((), "kmalloc"), "kstrndup": Alloc((), "kmalloc"), "kmemdup": Alloc((1,), "kmalloc"),
    "kmalloc_node": Alloc((0,), "kmalloc"), "kzalloc_node": Alloc((0,), "kmalloc"),
    "vmalloc": Alloc((0,), "vmalloc"), "vzalloc": Alloc((0,), "vmalloc"),
    "kvmalloc": Alloc((0,), "kvmalloc"), "kvzalloc": Alloc((0,), "kvmalloc"),
    "kvcalloc": Alloc((0, 1), "kvmalloc"), "kvmalloc_array": Alloc((0, 1), "kvmalloc"),
    "devm_kmalloc": Alloc((1,), "kmalloc", managed=True), "devm_kzalloc": Alloc((1,), "kmalloc", managed=True),
    "devm_kcalloc": Alloc((1, 2), "kmalloc", managed=True),
    "alloca": Alloc((0,), "stack", managed=True, can_fail=False, stack=True),
    "__builtin_alloca": Alloc((0,), "stack", managed=True, can_fail=False, stack=True),
    "_alloca": Alloc((0,), "stack", managed=True, can_fail=False, stack=True),
}
# Linux 6.10+ allocation profiling renames the allocators behind the kmalloc()/kzalloc() macros.
ALLOCATORS.update({
    "kmalloc_noprof": Alloc((0,), "kmalloc"), "kzalloc_noprof": Alloc((0,), "kmalloc"),
    "kcalloc_noprof": Alloc((0, 1), "kmalloc"), "kmalloc_array_noprof": Alloc((0, 1), "kmalloc"),
    "__kmalloc_noprof": Alloc((0,), "kmalloc"), "__kmalloc_cache_noprof": Alloc((2,), "kmalloc"),
    "kmalloc_trace": Alloc((2,), "kmalloc"), "__kmalloc": Alloc((0,), "kmalloc"),
    "kmalloc_large": Alloc((0,), "kmalloc"), "kmalloc_node_noprof": Alloc((0,), "kmalloc"),
    "kstrdup_noprof": Alloc((), "kmalloc"), "kmemdup_noprof": Alloc((1,), "kmalloc"),
    "vmalloc_noprof": Alloc((0,), "vmalloc"), "vzalloc_noprof": Alloc((0,), "vmalloc"),
    "kvmalloc_noprof": Alloc((0,), "kvmalloc"), "__kvmalloc_node_noprof": Alloc((0,), "kvmalloc"),
    "kvmalloc_node_noprof": Alloc((0,), "kvmalloc"), "kvzalloc_noprof": Alloc((0,), "kvmalloc"),
    "devm_kmalloc_noprof": Alloc((1,), "kmalloc", managed=True),
})

# Name -> index of the pointer argument that is released.
DEALLOCATORS: dict[str, int] = {
    "free": 0, "kfree": 0, "kvfree": 0, "vfree": 0, "kfree_sensitive": 0, "kzfree": 0, "devm_kfree": 1,
    "cfree": 0,
}
DEALLOCATOR_FOR = {"malloc": "free", "kmalloc": "kfree", "vmalloc": "vfree", "kvmalloc": "kvfree"}


@dataclass(frozen=True)
class Source:
    content: tuple = ()  # arguments whose pointee becomes attacker-controlled
    content_from: int | None = None  # every pointer argument from this index (scanf family)
    ret: bool = False  # the return value is attacker-controlled
    ret_content: bool = False  # the returned pointer points to attacker-controlled data
    label: str = ""


SOURCES: dict[str, Source] = {
    "recv": Source((1,), label="recv() buffer"), "recvfrom": Source((1,), label="recvfrom() buffer"),
    "recvmsg": Source((1,), label="recvmsg() message"), "read": Source((1,), label="read() buffer"),
    "pread": Source((1,), label="pread() buffer"), "fread": Source((0,), label="fread() buffer"),
    "fgets": Source((0,), label="fgets() buffer"), "fgetws": Source((0,), label="fgetws() buffer"),
    "gets": Source((0,), label="gets() buffer"), "getline": Source((0,), label="getline() buffer"),
    "scanf": Source(content_from=1, label="scanf()"), "fscanf": Source(content_from=2, label="fscanf()"),
    "sscanf": Source(content_from=2, label="sscanf()"), "wscanf": Source(content_from=1, label="wscanf()"),
    "fwscanf": Source(content_from=2, label="fwscanf()"), "swscanf": Source(content_from=2, label="swscanf()"),
    "getenv": Source(ret_content=True, label="getenv()"), "secure_getenv": Source(ret_content=True, label="getenv()"),
    "getchar": Source(ret=True, label="getchar()"), "fgetc": Source(ret=True, label="fgetc()"),
    "getc": Source(ret=True, label="getc()"),
    "rand": Source(ret=True, label="rand()"), "random": Source(ret=True, label="random()"),
    "copy_from_user": Source((0,), label="copy_from_user() buffer"),
    "_copy_from_user": Source((0,), label="copy_from_user() buffer"),
    "__copy_from_user": Source((0,), label="copy_from_user() buffer"),
    "raw_copy_from_user": Source((0,), label="copy_from_user() buffer"),
    "strncpy_from_user": Source((0,), label="strncpy_from_user() buffer"),
    "memdup_user": Source(ret_content=True, label="memdup_user() buffer"),
    "memdup_user_nul": Source(ret_content=True, label="memdup_user_nul() buffer"),
    "vmemdup_user": Source(ret_content=True, label="vmemdup_user() buffer"),
}

# Functions whose return value is derived from the *content* of argument 0 (parsers, lengths).
CONTENT_TO_RET = {"atoi", "atol", "atoll", "strtol", "strtoul", "strtoll", "strtoull", "strlen", "strnlen",
                  "wcslen", "wcstol", "wcstoul", "_wtoi", "simple_strtoul", "simple_strtol"}
# Kernel kstrto*(s, base, &res): *res derived from the content of s.
CONTENT_TO_OUT = {"kstrtoint": 2, "kstrtouint": 2, "kstrtol": 2, "kstrtoul": 2, "kstrtoll": 2, "kstrtoull": 2,
                  "kstrtou8": 2, "kstrtou16": 2, "kstrtos32": 2, "kstrtou32": 2}

# (dst, src) content copies.
CONTENT_COPY: dict[str, tuple[int, int]] = {
    "memcpy": (0, 1), "memmove": (0, 1), "__builtin_memcpy": (0, 1), "__memcpy": (0, 1), "strcpy": (0, 1),
    "strncpy": (0, 1), "strcat": (0, 1), "strncat": (0, 1), "wcscpy": (0, 1), "wcsncpy": (0, 1),
    "wcscat": (0, 1), "wcsncat": (0, 1), "strlcpy": (0, 1), "strscpy": (0, 1), "strlcat": (0, 1),
    "wmemcpy": (0, 1), "wmemmove": (0, 1),
    "__fixpoint_init_str": (0, 1), "__fixpoint_struct_copy": (0, 1),
}
# Functions returning one of their arguments.
RETURNS_ARG = {"memcpy": 0, "memmove": 0, "__builtin_memcpy": 0, "strcpy": 0, "strncpy": 0, "strcat": 0,
               "strncat": 0, "memset": 0, "fgets": 0, "strchr": 0, "strrchr": 0, "strstr": 0, "wcscpy": 0,
               "wcsncpy": 0, "wcscat": 0, "wcsncat": 0, "wcschr": 0, "memchr": 0, "wmemcpy": 0, "wmemmove": 0,
               "wmemset": 0, "fgetws": 0}
# sprintf family: output argument, first value argument.
PRINT_TO_BUFFER = {"sprintf": (0, 2), "snprintf": (0, 3), "vsprintf": (0, 2), "vsnprintf": (0, 3),
                   "swprintf": (0, 3), "scnprintf": (0, 3)}


@dataclass(frozen=True)
class CopySink:
    dst: int | None  # written buffer
    size: int
    src: int | None = None  # read buffer (checked for over-reads)
    elements: bool = False  # size counts elements of the buffer's type (wchar_t functions), not bytes


COPY_SINKS: dict[str, CopySink] = {
    "memcpy": CopySink(0, 2, 1), "memmove": CopySink(0, 2, 1), "__builtin_memcpy": CopySink(0, 2, 1),
    "__memcpy": CopySink(0, 2, 1), "memset": CopySink(0, 2), "__builtin_memset": CopySink(0, 2),
    "strncpy": CopySink(0, 2, 1), "strlcpy": CopySink(0, 2), "strscpy": CopySink(0, 2),
    "copy_from_user": CopySink(0, 2), "_copy_from_user": CopySink(0, 2), "__copy_from_user": CopySink(0, 2),
    "raw_copy_from_user": CopySink(0, 2), "copy_to_user": CopySink(None, 2, 1),
    "_copy_to_user": CopySink(None, 2, 1), "__copy_to_user": CopySink(None, 2, 1),
    "fgets": CopySink(0, 1), "read": CopySink(1, 2), "recv": CopySink(1, 2), "recvfrom": CopySink(1, 2),
    "snprintf": CopySink(0, 1), "vsnprintf": CopySink(0, 1),
    "wmemcpy": CopySink(0, 2, 1, True), "wmemmove": CopySink(0, 2, 1, True), "wmemset": CopySink(0, 2, None, True),
    "wcsncpy": CopySink(0, 2, 1, True), "swprintf": CopySink(0, 1, None, True),
    "vswprintf": CopySink(0, 1, None, True), "fgetws": CopySink(0, 1, None, True),
}
STRING_COPY_SINKS = {"strcpy": (0, 1), "strcat": (0, 1), "wcscpy": (0, 1), "wcscat": (0, 1)}
STRNCAT_SINKS = {"strncat": (0, 1, 2), "wcsncat": (0, 1, 2)}

FORMAT_SINKS: dict[str, int] = {
    "printf": 0, "vprintf": 0, "fprintf": 1, "vfprintf": 1, "sprintf": 1, "vsprintf": 1, "snprintf": 2,
    "vsnprintf": 2, "dprintf": 1, "syslog": 1, "vsyslog": 1, "printk": 0, "_printk": 0, "wprintf": 0,
    "fwprintf": 1, "swprintf": 2, "vwprintf": 0, "vfwprintf": 1, "vswprintf": 2, "warnx": 0, "warn": 0,
    "errx": 1, "err": 1, "panic": 0, "scnprintf": 2,
}
# Format functions whose values come from a va_list rather than from their own arguments.
VA_LIST_FORMATS = {"vprintf", "vfprintf", "vsprintf", "vsnprintf", "vsyslog", "vwprintf", "vfwprintf", "vswprintf"}
_CONVERSION = re.compile(r"%(?:\d+\$)?[-+ #0']*(\*|\d+)?(?:\.(\*|\d*))?(?:hh|h|ll|l|j|z|t|L|q|w|I64|I32|I)?"
                         r"([diouxXeEfFgGaAcCsSpnm%])")


def string_conversions(spelling: str | None, first: int, nargs: int) -> list[int]:
    """Indices of the arguments that a constant format string reads as strings (%s, %ls, %S)."""
    if not spelling:
        return []
    text = "".join(re.findall(r'(?:u8|u|U|L)?"((?:\\.|[^"\\])*)"', spelling, re.S))
    out: list[int] = []
    k = first
    for width, precision, conv in _CONVERSION.findall(text):
        if conv in "%m":
            continue
        k += (width == "*") + (precision == "*")
        if conv in "sS" and k < nargs:
            out.append(k)
        k += 1
    return out


COMMAND_SINKS: dict[str, tuple] = {
    "system": (0,), "popen": (0,), "_popen": (0,), "_wsystem": (0,), "_wpopen": (0,), "execl": (0, 1, 2, 3, 4),
    "execlp": (0, 1, 2, 3, 4), "execle": (0, 1, 2, 3, 4), "execv": (0, 1), "execvp": (0, 1), "_execl": (0, 1, 2, 3),
    "_wexecl": (0, 1, 2, 3), "_spawnl": (1, 2, 3, 4), "call_usermodehelper": (0, 1),
}

# Pointer arguments a library function dereferences.
DEREFS: dict[str, tuple] = {
    "memcpy": (0, 1), "memmove": (0, 1), "__builtin_memcpy": (0, 1), "memset": (0,), "memcmp": (0, 1),
    "strcpy": (0, 1), "strncpy": (0, 1), "strcat": (0, 1), "strncat": (0, 1), "strlen": (0,), "strnlen": (0,),
    "strcmp": (0, 1), "strncmp": (0, 1), "strchr": (0,), "strrchr": (0,), "strstr": (0, 1), "strdup": (0,),
    "puts": (0,), "fputs": (0, 1), "fgets": (0,), "printf": (0,), "sprintf": (0, 1), "snprintf": (0, 2),
    "atoi": (0,), "atol": (0,), "strtol": (0,), "strtoul": (0,), "wcslen": (0,), "wcscpy": (0, 1),
    "wcsncpy": (0, 1), "wcscat": (0, 1), "copy_from_user": (0,), "copy_to_user": (1,), "kstrdup": (0,),
    "kmemdup": (0,), "list_add": (0, 1), "list_add_tail": (0, 1), "list_del": (0,), "mutex_lock": (0,),
    "mutex_unlock": (0,), "spin_lock": (0,), "spin_unlock": (0,), "fclose": (0,), "fprintf": (0, 1),
    "fwrite": (0, 3), "fread": (0, 3), "printLine": (0,), "printWLine": (0,), "printStructLine": (0,),
    "printBytesLine": (0,), "decodeHexChars": (0, 2), "decodeHexWChars": (0, 2), "wmemcpy": (0, 1),
    "wmemmove": (0, 1), "wmemset": (0,), "wcsncat": (0, 1), "wcschr": (0,), "wcsstr": (0, 1),
}

# Library calls that neither retain nor free their pointer arguments.
NO_ESCAPE = set(DEREFS) | {"printk", "_printk", "pr_info", "pr_err", "printf", "fprintf", "vprintf", "syslog",
                            "copy_to_user", "copy_from_user", "memchr", "strnlen", "bcmp", "free", "kfree",
                            "vfree", "kvfree", "kfree_sensitive", "wprintf", "printLine", "printWLine",
                            "printIntLine", "printHexCharLine", "printStructLine", "printLongLine",
                            "printLongLongLine", "printSizeTLine", "printDoubleLine", "printFloatLine",
                            "printUnsignedLine", "printWcharLine", "printBytesLine", "printShortLine"}

# Calls that do not write memory visible to the caller (flow-sensitive memory facts survive them).
PURE = {"strlen", "strnlen", "strcmp", "strncmp", "memcmp", "strchr", "strrchr", "strstr", "printf", "fprintf",
        "puts", "printk", "_printk", "syslog", "abs", "labs", "atoi", "atol", "isdigit", "isalpha", "isspace",
        "toupper", "tolower", "wprintf", "printLine", "printWLine", "printIntLine", "printLongLine",
        "printHexCharLine", "printStructLine", "printUnsignedLine", "printSizeTLine", "printLongLongLine",
        "printDoubleLine", "printFloatLine", "printShortLine", "__builtin_expect", "rand", "random",
        "copy_to_user", "pr_info", "pr_err", "pr_warn", "dev_err", "dev_info", "dev_warn"}

NORETURN = {"exit", "_exit", "_Exit", "abort", "__assert_fail", "__assert_rtn", "_assert", "__builtin_trap",
            "__builtin_unreachable", "panic", "do_exit", "longjmp", "siglongjmp", "errx", "err",
            "__stack_chk_fail", "quick_exit", "pthread_exit", "__ubsan_handle_builtin_unreachable", "BUG",
            "__fortify_panic"}

# Kernel callbacks reached from user space: (ops struct, field) -> {param index: "value" | "content"}.
OPS_ENTRY: dict[tuple[str, str], dict[int, str]] = {
    ("file_operations", "write"): {2: "value"},
    ("file_operations", "read"): {2: "value"},
    ("file_operations", "unlocked_ioctl"): {1: "value", 2: "value"},
    ("file_operations", "compat_ioctl"): {1: "value", 2: "value"},
    ("file_operations", "llseek"): {1: "value"},
    ("proc_ops", "proc_write"): {2: "value"},
    ("proc_ops", "proc_read"): {2: "value"},
    ("proc_ops", "proc_ioctl"): {1: "value", 2: "value"},
    ("device_attribute", "store"): {2: "content", 3: "value"},
    ("kobj_attribute", "store"): {2: "content", 3: "value"},
    ("kernel_param_ops", "set"): {0: "content"},
}
OPS_LABELS = {"write": "write() count from user space", "read": "read() count from user space",
              "unlocked_ioctl": "ioctl() argument from user space", "compat_ioctl": "ioctl() argument from user space",
              "llseek": "llseek() offset from user space", "store": "sysfs store() input"}


@dataclass
class EntryPoint:
    function: str
    params: dict = field(default_factory=dict)  # index -> "value" | "content"
    label: str = "configured entry point"


def record_basename(name: str) -> str:
    for prefix in ("const ", "volatile ", "struct ", "union "):
        while name.startswith(prefix):
            name = name[len(prefix):]
    return name.strip()
