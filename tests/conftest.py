import os
import shlex
import shutil
import textwrap

import pytest

from fixpoint.capture import toolchain
from fixpoint.engine import ScanConfig, scan
from fixpoint.frontend.parse import CompileCommand
from fixpoint.models import EntryPoint

PRELUDE = """
typedef unsigned long size_t;
typedef long ssize_t;
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
#define NULL ((void *)0)
void *malloc(size_t n);
void *calloc(size_t n, size_t m);
void free(void *p);
void *memcpy(void *d, const void *s, size_t n);
void *memset(void *d, int c, size_t n);
char *strcpy(char *d, const char *s);
size_t strlen(const char *s);
int printf(const char *fmt, ...);
int snprintf(char *b, size_t n, const char *fmt, ...);
ssize_t recv(int fd, void *buf, size_t n, int flags);
int atoi(const char *s);
int system(const char *cmd);
"""

BASE_ARGS = ["-x", "c", "--target=x86_64-linux-gnu", "-nostdinc", "-w"]


def scan_code(tmp_path, code: str, entries=None, refute=True, name="t.c"):
    path = tmp_path / name
    path.write_text(PRELUDE + textwrap.dedent(code))
    cfg = ScanConfig(root=str(tmp_path), roots=[str(tmp_path)], entries=entries or [], refute=refute)
    return scan([CompileCommand(str(path), str(tmp_path), BASE_ARGS)], cfg)


def rules(result, function=None):
    return sorted(f.rule for f in result.findings if function is None or f.function.split("@")[0] == function)


def entry(function, **params):
    return EntryPoint(function, {int(k[1:]): v for k, v in params.items()}, "test input")


@pytest.fixture
def system_cflags():
    """Flags that make real libc headers visible: FIXPOINT_TEST_CFLAGS, or the host compiler's search list."""
    flags = os.environ.get("FIXPOINT_TEST_CFLAGS")
    if flags:
        return shlex.split(flags, posix=os.name != "nt")
    cc = shutil.which("cc") or shutil.which("gcc")
    if os.name == "nt" or cc is None:
        pytest.skip("needs a GCC-compatible host compiler (or FIXPOINT_TEST_CFLAGS)")
    info = toolchain.query(cc, ())
    return [f"--target={info['triple']}", "-nostdinc"] + [x for d in info["includes"] for x in ("-isystem", d)]
