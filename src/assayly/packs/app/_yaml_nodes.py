"""YAML node helpers shared by the checks that read YAML with line numbers.

Checks compose YAML into a node graph (``yaml.compose``) to keep each value's line. Aliases let a
small file describe a huge value, and an anchor can refer to itself, so a reader checks the
expanded size first (:func:`expanded_size`) and then reads the graph.
"""

from __future__ import annotations

import yaml


def expanded_size(node: yaml.Node, sizes: dict[int, int], budget: int) -> int:
    """Characters and nodes the value would hold with every alias expanded, capped at
    ``budget + 1`` (shared nodes are measured once and counted at every use)."""
    if id(node) in sizes:
        return sizes[id(node)]
    sizes[id(node)] = budget + 1  # a node reached again while measuring is a cycle: too big
    if isinstance(node, yaml.ScalarNode):
        size = 1 + len(node.value)
    elif isinstance(node, yaml.SequenceNode):
        size = 1
        for item in node.value:
            size += expanded_size(item, sizes, budget)
            if size > budget:
                break
    elif isinstance(node, yaml.MappingNode):
        size = 1
        for key, value in node.value:
            size += expanded_size(key, sizes, budget) + expanded_size(value, sizes, budget)
            if size > budget:
                break
    else:
        size = 1
    sizes[id(node)] = min(size, budget + 1)
    return sizes[id(node)]


def get(node: yaml.Node | None, key: str) -> yaml.Node | None:
    """The value of ``key`` in a mapping node (the last one, as PyYAML builds it), or None."""
    if not isinstance(node, yaml.MappingNode):
        return None
    found = None
    for k, v in node.value:
        if isinstance(k, yaml.ScalarNode) and k.value == key:
            found = v
    return found


def items(node: yaml.Node | None) -> list[tuple[str, yaml.Node, yaml.Node]]:
    """(key, key node, value node) of a mapping node with scalar keys."""
    if not isinstance(node, yaml.MappingNode):
        return []
    return [(k.value, k, v) for k, v in node.value if isinstance(k, yaml.ScalarNode)]


def scalar_node(node: yaml.Node | None) -> yaml.ScalarNode | None:
    return node if isinstance(node, yaml.ScalarNode) else None


def scalar(node: yaml.Node | None) -> str | None:
    return node.value if isinstance(node, yaml.ScalarNode) else None


def line(node: yaml.Node) -> int:
    return node.start_mark.line + 1


# --- YAML merge keys (`<<: *anchor`) -------------------------------------------------------------

MERGE_DEPTH = 11  # merge keys followed through at most this many mappings


def _merged(node: yaml.Node | None) -> list[yaml.Node]:
    """The mappings a ``<<`` merge key brings in, first one first."""
    source = get(node, "<<")
    if isinstance(source, yaml.SequenceNode):
        return list(source.value)
    return [source] if source is not None else []


def value(node: yaml.Node | None, key: str, depth: int = 0) -> yaml.Node | None:
    """``key`` in a mapping, also through ``<<`` merge keys (the mapping's own key wins, then the
    first merged mapping that has it)."""
    if depth > MERGE_DEPTH:  # the same boundary as entries()
        return None
    found = get(node, key)
    if found is not None:
        return found
    for source in _merged(node):
        found = value(source, key, depth + 1)
        if found is not None:
            return found
    return None


def entries(node: yaml.Node | None, depth: int = 0) -> dict[str, tuple[yaml.Node, yaml.Node]]:
    """name -> (key node, value node) of a mapping, merge keys included."""
    out: dict[str, tuple[yaml.Node, yaml.Node]] = {}
    if depth > MERGE_DEPTH:
        return out
    for source in reversed(_merged(node)):  # an earlier merged mapping wins over a later one
        out.update(entries(source, depth + 1))
    for name, key, val in items(node):
        if name != "<<":
            out[name] = (key, val)
    return out
