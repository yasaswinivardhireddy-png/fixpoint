"""Unified diffs: generate, parse and apply (exact context, small offset search)."""

from __future__ import annotations

import difflib
import os
import re
from dataclasses import dataclass, field


class PatchError(ValueError):
    pass


@dataclass
class Hunk:
    old_start: int
    old_len: int
    new_start: int
    new_len: int
    lines: list = field(default_factory=list)  # (" " | "-" | "+", text)


@dataclass
class FilePatch:
    path: str
    hunks: list = field(default_factory=list)

    def added(self) -> list[str]:
        return [t for h in self.hunks for k, t in h.lines if k == "+"]

    def removed(self) -> list[str]:
        return [t for h in self.hunks for k, t in h.lines if k == "-"]


def make_diff(rel: str, old: str, new: str) -> str:
    rel = rel.replace("\\", "/")
    return "".join(difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True),
                                        fromfile=f"a/{rel}", tofile=f"b/{rel}", n=3))


_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def parse_diff(text: str) -> list[FilePatch]:
    files: list[FilePatch] = []
    cur: FilePatch | None = None
    hunk: Hunk | None = None
    for raw in text.splitlines():
        if raw.startswith("--- "):
            continue
        if raw.startswith("+++ "):
            path = raw[4:].strip().split("\t")[0]
            path = path[2:] if path.startswith(("a/", "b/")) else path
            cur = FilePatch(path)
            files.append(cur)
            hunk = None
            continue
        m = _HUNK.match(raw)
        if m:
            if cur is None:
                raise PatchError("hunk before file header")
            hunk = Hunk(int(m.group(1)), int(m.group(2) or 1), int(m.group(3)), int(m.group(4) or 1))
            cur.hunks.append(hunk)
            continue
        if hunk is None:
            continue
        if raw.startswith("\\"):
            continue
        kind = raw[:1] if raw[:1] in (" ", "-", "+") else " "
        hunk.lines.append((kind, raw[1:] if raw[:1] in (" ", "-", "+") else raw))
    if not files or not any(f.hunks for f in files):
        raise PatchError("no hunks in the diff")
    return files


def apply_patch(root: str, text: str) -> dict[str, str]:
    """Returns {relative path: new content}; raises PatchError when a hunk does not apply."""
    out: dict[str, str] = {}
    for fp in parse_diff(text):
        full = os.path.normpath(os.path.join(root, fp.path))
        if not full.startswith(os.path.normpath(root) + os.sep):
            raise PatchError(f"path escapes the repository: {fp.path}")
        try:
            with open(full, encoding="utf-8", newline="") as fh:
                original = fh.read()
        except OSError as exc:
            raise PatchError(f"cannot read {fp.path}") from exc
        nl = "\r\n" if "\r\n" in original else "\n"
        lines = original.split(nl)
        delta = 0
        for h in fp.hunks:
            old = [t for k, t in h.lines if k in (" ", "-")]
            new = [t for k, t in h.lines if k in (" ", "+")]
            want = h.old_start - 1 + delta
            pos = None
            for off in (0, -1, 1, -2, 2, -3, 3, -5, 5, -8, 8):
                p = want + off
                if 0 <= p <= len(lines) - len(old) and lines[p:p + len(old)] == old:
                    pos = p
                    break
            if pos is None:
                raise PatchError(f"hunk at line {h.old_start} of {fp.path} does not apply")
            lines[pos:pos + len(old)] = new
            delta += len(new) - len(old)
        out[fp.path] = nl.join(lines)
    return out


def write_files(root: str, contents: dict[str, str]) -> None:
    for rel, text in contents.items():
        with open(os.path.join(root, rel), "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
