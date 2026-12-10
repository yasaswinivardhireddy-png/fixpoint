"""Control-flow helpers and a generic forward dataflow solver with branch-edge refinement and loop widening."""

from __future__ import annotations

import heapq
from collections import defaultdict
from typing import Protocol

from ..ir import Function

WIDEN_AFTER = 3
MAX_VISITS = 60


def rpo(f: Function) -> list[int]:
    """Reverse postorder of the blocks reachable from the entry block."""
    seen: set[int] = set()
    post: list[int] = []
    if not f.blocks:
        return []
    stack = [(0, iter(f.blocks[0].succs))]
    seen.add(0)
    while stack:
        node, it = stack[-1]
        nxt = next(it, None)
        if nxt is None:
            stack.pop()
            post.append(node)
        elif nxt not in seen:
            seen.add(nxt)
            stack.append((nxt, iter(f.blocks[nxt].succs)))
    return post[::-1]


def loop_headers(f: Function, order: list[int] | None = None) -> set[int]:
    order = order if order is not None else rpo(f)
    pos = {b: i for i, b in enumerate(order)}
    heads = set()
    for b in order:
        for s in f.blocks[b].succs:
            if s in pos and pos[s] <= pos[b]:
                heads.add(s)
    return heads


class Analysis(Protocol):
    def entry(self, f: Function): ...

    def transfer(self, f: Function, block, state): ...

    def edge(self, f: Function, block, succ: int, state): ...

    def join(self, a, b): ...

    def widen(self, old, new): ...

    def equal(self, a, b) -> bool: ...


def solve(f: Function, a: Analysis) -> dict:
    """Returns the state at the entry of every reachable block (absent = unreachable)."""
    order = rpo(f)
    if not order:
        return {}
    pos = {b: i for i, b in enumerate(order)}
    heads = loop_headers(f, order)
    states = {order[0]: a.entry(f)}
    visits: dict[int, int] = defaultdict(int)
    queue = [(0, order[0])]
    queued = {order[0]}
    while queue:
        _, b = heapq.heappop(queue)
        queued.discard(b)
        out = a.transfer(f, f.blocks[b], states[b])
        if out is None:
            continue
        for s in f.blocks[b].succs:
            if s not in pos:
                continue
            es = a.edge(f, f.blocks[b], s, out)
            if es is None:
                continue
            if s in states:
                new = a.join(states[s], es)
                if s in heads and visits[s] >= WIDEN_AFTER:
                    new = a.widen(states[s], new)
                if a.equal(new, states[s]):
                    continue
                states[s] = new
            else:
                states[s] = es
            visits[s] += 1
            if visits[s] > MAX_VISITS:
                continue
            if s not in queued:
                heapq.heappush(queue, (pos[s], s))
                queued.add(s)
    return states


def sccs(nodes, succ) -> list[list]:
    """Tarjan's strongly connected components, in reverse topological order (callees before callers)."""
    index: dict = {}
    low: dict = {}
    on: set = set()
    stack: list = []
    out: list = []
    counter = [0]

    for root in nodes:
        if root in index:
            continue
        work = [(root, iter(succ(root)))]
        index[root] = low[root] = counter[0]
        counter[0] += 1
        stack.append(root)
        on.add(root)
        while work:
            v, it = work[-1]
            w = next(it, None)
            if w is not None:
                if w not in index:
                    index[w] = low[w] = counter[0]
                    counter[0] += 1
                    stack.append(w)
                    on.add(w)
                    work.append((w, iter(succ(w))))
                elif w in on:
                    low[v] = min(low[v], index[w])
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[v])
            if low[v] == index[v]:
                comp = []
                while True:
                    x = stack.pop()
                    on.discard(x)
                    comp.append(x)
                    if x == v:
                        break
                out.append(comp)
    return out
