"""GitLab CI/CD pipelines: unpinned includes and images, literal credentials, job timeouts.

Reads ``.gitlab-ci.yml`` (also in a sub-project) and the files it includes with ``include: local``
as YAML (nothing is run and no network is used) and reports, with the GitLab page each rule
follows (``data/gitlab-ci.yaml``):

- ``include: project`` without a commit SHA ``ref``, CI/CD components by a moving version, and
  ``include: remote`` without ``integrity``;
- ``image`` and ``services`` not pinned by digest (review);
- variables whose name says they hold a credential and whose value is written in the file
  (review, names only);
- jobs without a ``timeout`` (review: the project default is a setting outside the repository).
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Any, ClassVar, Literal

import yaml
from pydantic import ValidationError

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Evidence, Finding, Location, Severity, ToolInfo
from assayly.packs.app._tools import cwe, iter_files
from assayly.packs.app._yaml_nodes import (
    entries,
    expanded_size,
    get,
    items,
    line,
    scalar,
    value,
)

TOOL = ToolInfo(name="assayly", version=__version__)
MAX_BYTES = 1_000_000
MAX_EXTENDS = 11  # "The `extends` keyword supports up to eleven levels of inheritance"
_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_DIGEST = re.compile(r"@[a-z0-9]+:[0-9a-fA-F]{32,}$")
_VARIABLE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
_ESCAPED = "$$"  # a literal dollar sign in a GitLab variable value
_NULL = {"", "~", "null", "Null", "NULL"}
_SHOWN = 200  # longest value quoted in a message
_LISTED = 10  # names listed in a message
_MAX_VISITS = 10_000  # steps through repeated includes when working out the merge order


@cache
def load_rules() -> dict[str, Any]:
    text = (files("assayly.packs.app") / "data" / "gitlab-ci.yaml").read_text(encoding="utf-8")
    data: dict[str, Any] = yaml.safe_load(text)
    return data


def is_pipeline(rel: str, names: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(rel.rsplit("/", 1)[-1], name) for name in names)


class _Unreadable(Exception):
    pass


def _root(text: str) -> yaml.MappingNode:
    """The configuration document: the only one, or the one after a ``spec:`` header."""
    try:
        documents = [node for node in yaml.compose_all(text) if node is not None]
    except yaml.YAMLError as error:
        raise _Unreadable("not valid YAML") from error
    except RecursionError as error:
        raise _Unreadable("nested too deeply") from error
    if not documents:
        raise _Unreadable("empty")
    if len(documents) == 2 and get(documents[0], "spec") is not None:
        documents = documents[1:]
    if len(documents) > 1:
        raise _Unreadable("more than one document")
    node = documents[0]
    budget = 2 * len(text) + 10_000
    if expanded_size(node, {}, budget) > budget:
        raise _Unreadable("YAML aliases expand too far")
    if not isinstance(node, yaml.MappingNode):
        raise _Unreadable("the top level is not a mapping")
    return node


def _unset(node: yaml.Node | None) -> bool:
    return node is None or (isinstance(node, yaml.ScalarNode) and node.value in _NULL)


# --- reading a pipeline -------------------------------------------------------------------------


@dataclass
class _File:
    rel: str
    root: yaml.MappingNode


@dataclass
class _Pipeline:
    rel: str  # the pipeline file
    files: list[_File] = field(default_factory=list)
    children: dict[str, list[str]] = field(default_factory=dict)  # file -> local files it includes
    remote: bool = False  # it includes files from other projects, templates or URLs (not read)

    def merge_order(self) -> list[_File]:
        """Files in GitLab's merge order: a file's includes first (in order, nested ones before
        the file that includes them), then the file itself, so a later file overrides. A file
        included more than once takes its last place; an include back into a file that is being
        read is skipped, and so are includes past ``_MAX_VISITS`` steps."""
        by_rel = {file.rel: file for file in self.files}
        visits: list[str] = []
        stack: list[tuple[str, bool, frozenset[str]]] = [(self.rel, False, frozenset())]
        steps = 0
        while stack:
            rel, expanded, above = stack.pop()
            if expanded:
                visits.append(rel)
                continue
            stack.append((rel, True, above))
            steps += 1
            if steps > _MAX_VISITS:
                continue
            inside = above | {rel}
            children = self.children.get(rel, [])
            stack.extend((c, False, inside) for c in reversed(children) if c not in inside)
        last = {rel: index for index, rel in enumerate(visits)}
        return [
            by_rel[rel] for index, rel in enumerate(visits) if last[rel] == index and rel in by_rel
        ]


class GitlabCiCheck(Check):
    id = "app.gitlab-ci"
    report_rules, report_covers = declared_rules("assayly.packs.app", id)
    title = "GitLab CI/CD pipeline hardening"
    description: ClassVar[str] = (
        "Reports GitLab CI/CD pipelines that include other projects' files without a commit SHA, "
        "components by a moving version, remote files without an integrity hash, images not "
        "pinned by digest, credentials written in variables, and jobs without a timeout."
    )
    reports_inputs: ClassVar[bool] = True

    def __init__(self, rules: dict[str, Any] | None = None) -> None:
        self._rules = rules

    def run(self, ctx: CheckContext) -> list[Finding]:
        rules = self._rules or load_rules()
        findings: list[Finding] = []
        skip = set(rules["skip_dirs"])
        done: set[str] = set()  # files already reported (a sub-project may include a shared one)
        timed: set[str] = set()
        # Every pipeline is read first: a file shared by several pipelines runs the images of each.
        pipelines: list[tuple[_Pipeline, list[Finding]]] = []
        images = _Images()
        for path in iter_files(ctx.target):
            rel = path.relative_to(ctx.target).as_posix()
            if not is_pipeline(rel, rules["files"]) or skip & set(rel.split("/")[:-1]):
                continue
            pipeline = _Pipeline(rel)
            unreadable: list[Finding] = []
            for file_rel, node in _read_pipeline(ctx, rules, path, rel, pipeline.children):
                if isinstance(node, Finding):
                    if file_rel not in done:
                        unreadable.append(node)
                    done.add(file_rel)
                    continue
                pipeline.files.append(_File(file_rel, node))
            pipeline.remote = any(
                kind != "local" for f in pipeline.files for kind, _, _ in _includes(f.root)
            )
            _collect_images(rules, pipeline, _known_variables(pipeline), images)
            pipelines.append((pipeline, unreadable))
        for pipeline, unreadable in pipelines:
            findings.extend(unreadable)
            for file in pipeline.files:
                if file.rel in done:
                    continue
                done.add(file.rel)
                findings.extend(_include_findings(ctx, rules, file))
                if file.rel in images.found:
                    findings.append(_image_finding(ctx, file.rel, images.found[file.rel]))
                findings.extend(_credential_findings(ctx, rules, file))
            findings.extend(_timeout_findings(ctx, rules, pipeline, timed))
        return findings


def _read(ctx: CheckContext, path: Path, rel: str) -> yaml.MappingNode | Finding:
    ctx.note_input(rel)
    try:
        if path.stat().st_size > MAX_BYTES:
            raise _Unreadable("larger than 1 MB")
        return _root(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError):
        return _unreadable(ctx, rel, "cannot be read as UTF-8 text")
    except _Unreadable as error:
        return _unreadable(ctx, rel, str(error))


def _read_pipeline(
    ctx: CheckContext,
    rules: dict[str, Any],
    path: Path,
    rel: str,
    children: dict[str, list[str]],
) -> Iterator[tuple[str, yaml.MappingNode | Finding]]:
    """The pipeline file, then the files it includes with ``include: local`` (also through other
    local files), each read once. ``children`` gets every local include of each file in order,
    repeated ones too: they decide the merge order. Local paths start at the pipeline's project
    folder."""
    try:
        Location(path=rel)
    except ValidationError:  # a name the report cannot hold
        return
    target = ctx.target.resolve()
    base = path.parent
    queue: list[tuple[Path, str]] = [(path, rel)]
    seen = {rel}
    budget = rules["max_local_files"]
    while queue:
        current, current_rel = queue.pop(0)
        node = _read(ctx, current, current_rel)
        yield current_rel, node
        if isinstance(node, Finding):
            continue
        for kind, _, entry in _includes(node):
            pattern = scalar(entry)
            if kind != "local" or not pattern:
                continue
            for found in _local(base, pattern):
                try:
                    found_rel = found.resolve().relative_to(target).as_posix()
                    Location(path=found_rel)
                except (OSError, ValueError, ValidationError):  # outside the target, or a bad name
                    continue
                if found_rel not in seen:
                    if len(seen) > budget:
                        continue
                    seen.add(found_rel)
                    queue.append((found, found_rel))
                children.setdefault(current_rel, []).append(found_rel)


def _local(base: Path, pattern: str) -> list[Path]:
    """Files a local include names: a path from the project folder, or a glob."""
    clean = pattern.strip().lstrip("/")
    parts = clean.split("/")
    if not clean or "$" in clean or ".." in parts or not clean.endswith((".yml", ".yaml")):
        return []
    if any(c in clean for c in "*?["):
        try:
            return sorted(p for p in base.glob(clean) if p.is_file())
        except (OSError, ValueError):
            return []
    try:
        candidate = base / clean
        return [candidate] if candidate.is_file() else []
    except (OSError, ValueError):  # a name no file can have, such as one that is too long
        return []


def _includes(root: yaml.Node) -> list[tuple[str, yaml.Node, yaml.Node]]:
    """(kind, include entry, the value of its kind key) for each `include` entry."""
    node = get(root, "include")
    listed = node.value if isinstance(node, yaml.SequenceNode) else [node] if node else []
    out: list[tuple[str, yaml.Node, yaml.Node]] = []
    for entry in listed:
        if isinstance(entry, yaml.ScalarNode):
            remote = entry.value.strip().lower().startswith(("http://", "https://"))
            out.append(("remote" if remote else "local", entry, entry))
            continue
        for kind in ("local", "project", "remote", "template", "component"):
            found = value(entry, kind)
            if found is not None:
                out.append((kind, entry, found))
                break
    return out


# --- includes -----------------------------------------------------------------------------------


def _include_findings(ctx: CheckContext, rules: dict[str, Any], file: _File) -> list[Finding]:
    spec = rules["includes"]
    release = re.compile(spec["release"])
    moving = [re.compile(p) for p in spec["moving"]]
    found: list[Finding] = []
    for kind, entry, val in _includes(file.root):
        here = Location(path=file.rel, start_line=line(val))
        name = _short(scalar(val) or "")
        if kind == "project":
            ref = (scalar(value(entry, "ref")) or "").strip()
            if not ref:
                found.append(
                    _unpinned(
                        ctx,
                        rules,
                        here,
                        f"project {name!r}",
                        None,
                        "the "
                        "project's default branch (HEAD), whatever it holds when "
                        "the pipeline runs",
                    )
                )
            elif not _SHA.fullmatch(ref):
                found.append(
                    _unpinned(
                        ctx,
                        rules,
                        here,
                        f"project {name!r}",
                        ref,
                        "a branch or tag, which can move to other commits",
                    )
                )
        elif kind == "component":
            text = scalar(val) or ""
            version = text.rsplit("@", 1)[1].strip() if "@" in text else ""
            component = _short(text.rsplit("@", 1)[0])
            if not version or any(p.fullmatch(version) for p in moving):
                why = "the latest release that matches it" if version else "no version"
                found.append(
                    _unpinned(
                        ctx,
                        rules,
                        here,
                        f"component {component!r}",
                        version or None,
                        why,
                        confirmed=True,
                    )
                )
            elif not _SHA.fullmatch(version) and not release.fullmatch(version):
                found.append(
                    _unpinned(
                        ctx,
                        rules,
                        here,
                        f"component {component!r}",
                        version,
                        "a branch or tag, not a catalog release",
                    )
                )
        elif kind == "remote" and _unset(value(entry, "integrity")):
            found.append(_remote(ctx, rules, here, name))
    return found


def _unpinned(
    ctx: CheckContext,
    rules: dict[str, Any],
    here: Location,
    what: str,
    ref: str | None,
    why: str,
    *,
    confirmed: bool | None = None,
) -> Finding:
    # A missing ref, or a moving component version, is what GitLab calls unsafe; a named ref may
    # be a protected tag, so it is for review.
    sure = ref is None if confirmed is None else confirmed
    source = "components" if what.startswith("component") else "pipeline-security"
    by = "without a ref" if ref is None else f"by {_short(ref)!r}"
    return ctx.finding(
        rule_id="gitlab-include-unpinned",
        title="Pipeline includes another project's configuration by a moving reference",
        message=f"{here.path} includes the {what} {by}: {why}. Whoever can change that reference "
        "changes the jobs this pipeline runs, with its variables and runners.",
        severity=Severity.MEDIUM,
        tool=TOOL,
        locations=[here],
        evidence=[_evidence(ctx, rules, source, here, what)] if sure else [],
        classifications=[cwe(829)],
        remediation="Pin `ref:` to a full commit SHA (keep the tag in a comment); pin components "
        "to a full catalog release such as 1.2.3 or a commit SHA.",
    )


def _remote(ctx: CheckContext, rules: dict[str, Any], here: Location, url: str) -> Finding:
    return ctx.finding(
        rule_id="gitlab-include-remote-unverified",
        title="Remote pipeline file included without an integrity hash",
        message=f"{here.path} includes {url!r} without `integrity`: whatever that URL serves when "
        "the pipeline runs becomes part of it.",
        severity=Severity.MEDIUM,
        tool=TOOL,
        locations=[here],
        evidence=[_evidence(ctx, rules, "ci-yaml", here, url)],
        classifications=[cwe(494)],
        remediation="Copy the file into the repository, or add `integrity:` with the SHA256 hash "
        "of the content (GitLab 17.9 and later) so a changed file fails the pipeline.",
    )


# --- images -------------------------------------------------------------------------------------


def _jobs_and_templates(root: yaml.Node, rules: dict[str, Any]) -> list[tuple[str, yaml.Node]]:
    """Top-level keys that define jobs or hidden templates (mappings), with their values."""
    not_jobs = set(rules["not_jobs"])
    return [
        (name, val)
        for name, _, val in items(root)
        if name not in not_jobs and name != "<<" and isinstance(val, yaml.MappingNode)
    ]


def _variables(node: yaml.Node | None) -> dict[str, tuple[yaml.Node, str | None, bool]]:
    """name -> (key node, literal value or None, whether `$` names expand) of a `variables`
    mapping (also the ``{value: ..., expand: false}`` form)."""
    out: dict[str, tuple[yaml.Node, str | None, bool]] = {}
    for name, (key, val) in entries(node).items():
        if isinstance(val, yaml.MappingNode):
            expands = (scalar(value(val, "expand")) or "true").strip().lower() != "false"
            out[name] = (key, scalar(value(val, "value")), expands)
        else:
            out[name] = (key, scalar(val), True)
    return out


def _known_variables(pipeline: _Pipeline) -> dict[str, str]:
    """Top-level variables, from every file of the pipeline, merged as GitLab merges the files
    (the pipeline file's own value wins over an included one); see ``_values``."""
    known: dict[str, str] = {}
    for file in pipeline.merge_order():
        known.update(_values(value(file.root, "variables")))
    return known


def _values(node: yaml.Node | None) -> dict[str, str]:
    """name -> value of a `variables` mapping, for resolving images. A value that is not a literal
    (`!reference [...]`) is not known here: it stays ``${NAME}``, so it hides a value it
    overrides and an image built from it is named as set elsewhere."""
    return {
        name: text if text is not None else f"${{{name}}}"
        for name, (_, text, _) in _variables(node).items()
    }


_IMAGE_KEYS = ("image", "services")
# Where a job's image is read: an image's mapping is merged key by key, `services` is a list.
_IMAGE_PATHS = (("image", ("image", "name")), ("services", ("services",)))


def _image_nodes(owner: yaml.Node | None, keys: Sequence[str] = _IMAGE_KEYS) -> list[yaml.Node]:
    """The `image` and `services` entries of a mapping (a job, a template, `default`)."""
    nodes: list[yaml.Node] = []
    for key in keys:
        nodes.extend(_key_images(key, value(owner, key)))
    return nodes


def _key_images(key: str, node: yaml.Node | None) -> list[yaml.Node]:
    """The image entries of an `image` value (one) or a `services` value (a list)."""
    if node is None or _unset(node):
        return []
    if key == "image":
        return [node]
    return list(node.value) if isinstance(node, yaml.SequenceNode) else []


def _image_refs(
    nodes: Sequence[yaml.Node], variables: dict[str, str]
) -> Iterator[tuple[yaml.Node, str, bool]]:
    """(node, image as written or resolved, whether a variable could not be resolved)."""
    for node in nodes:
        name = node if isinstance(node, yaml.ScalarNode) else value(node, "name")
        text = (scalar(name) or "").strip()
        if not text or name is None:
            continue
        resolved = _VARIABLE.sub(lambda m: variables.get(m.group(1), m.group(0)), text)
        yield name, resolved.strip(), "$" in resolved


# A job defined in several files: (file, definition) in merge order.
_Definitions = dict[str, list[tuple[str, yaml.Node]]]


def _definitions(pipeline: _Pipeline, rules: dict[str, Any]) -> _Definitions:
    """Jobs and templates of the pipeline, each with its definitions in merge order (a later one
    overrides the keys it sets)."""
    out: _Definitions = {}
    for file in pipeline.merge_order():
        for name, val in _jobs_and_templates(file.root, rules):
            out.setdefault(name, []).append((file.rel, val))
    return out


def _parents(definitions: Sequence[tuple[str, yaml.Node]]) -> list[str]:
    """The names a job extends, in order."""
    node = _effective([d for _, d in definitions], "extends")
    listed = node.value if isinstance(node, yaml.SequenceNode) else [node]
    return [name for name in (scalar(item) for item in listed) if name]


# What a job's key resolves to: (file, value; None when set to null), or None when no definition
# in its `extends` chain sets it.
_Resolved = tuple[str, yaml.Node | None] | None


_Path = tuple[str, ...]


def _job_key(
    name: str,
    path: _Path,
    definitions: _Definitions,
    memo: dict[tuple[str, _Path], _Resolved],
    depth: int,
) -> _Resolved:
    """A key of a job as GitLab merges it, at a path into nested mappings (``("image", "name")``,
    ``("inherit", "variables")``), since GitLab merges mappings key by key: its own last
    definition that sets it, else the last parent in `extends` that has it. Each (job, path) is
    resolved once; a loop or a chain longer than GitLab allows gives None."""
    if (name, path) in memo:
        return memo[(name, path)]
    if name not in definitions or depth > MAX_EXTENDS:
        return None
    memo[(name, path)] = None  # in progress: a loop back to it finds nothing
    found: _Resolved = None
    for rel, definition in reversed(definitions[name]):
        here = _at(definition, path)
        if here is not None:
            found = (rel, here[0])
            break
    if found is None:
        for parent in reversed(_parents(definitions[name])):
            found = _job_key(parent, path, definitions, memo, depth + 1)
            if found is not None:
                break
    memo[(name, path)] = found
    return found


def _at(node: yaml.Node | None, path: _Path) -> tuple[yaml.Node | None] | None:
    """What a definition sets at the path: (the value,), (None,) when it sets it to null, or None
    when it does not set it. A scalar on the way sets the whole value (`image: node:18` is the
    image's name)."""
    for part in path:
        node = value(node, part)
        if node is None:
            return None
        if _unset(node):
            return (None,)
        if not isinstance(node, yaml.MappingNode):
            return (node,)
    return (node,)


# How a job's `variables` end up: not set, set to null, or a mapping.
_VarState = Literal["absent", "null", "mapping"]


def _job_variables(
    name: str,
    definitions: _Definitions,
    memo: dict[str, tuple[dict[str, str], _VarState]],
    depth: int,
) -> tuple[dict[str, str], _VarState]:
    """The job's own variables (see ``_values``), merged as GitLab merges mappings: through
    `extends` (a later parent wins, the job's own definitions win over its parents) and across
    files, where `variables: null` drops what came before it and a later mapping starts again
    from there."""
    if name in memo:
        return memo[name]
    if name not in definitions or depth > MAX_EXTENDS:
        return {}, "absent"
    memo[name] = ({}, "absent")  # in progress
    out: dict[str, str] = {}
    state: _VarState = "absent"
    steps = [
        _job_variables(parent, definitions, memo, depth + 1)
        for parent in _parents(definitions[name])
    ]
    for _, definition in definitions[name]:
        given = value(definition, "variables")
        if given is not None:
            steps.append((_values(given), "null" if _unset(given) else "mapping"))
    for found, step in steps:
        if step == "null":
            out, state = {}, "null"
        elif step == "mapping":
            out.update(found)
            state = "mapping"
    memo[name] = (out, state)
    return out, state


def _extended(name: str, definitions: _Definitions, reached: set[str], depth: int) -> None:
    """Add the names a job extends, directly or not, to ``reached``."""
    if depth > MAX_EXTENDS or name not in definitions:
        return
    for parent in _parents(definitions[name]):
        if parent not in reached:
            reached.add(parent)
            _extended(parent, definitions, reached, depth + 1)


@dataclass
class _Images:
    """Images not pinned by digest, gathered over every pipeline: file -> image -> (its first node
    in that file, whether a variable could not be resolved)."""

    found: dict[str, dict[str, tuple[yaml.Node, bool]]] = field(default_factory=dict)

    def add(self, rel: str, nodes: Sequence[yaml.Node], variables: dict[str, str]) -> None:
        for node, image, unresolved in _image_refs(nodes, variables):
            if unresolved or not _DIGEST.search(image):
                shown = self.found.setdefault(rel, {})
                if image not in shown or line(node) < line(shown[image][0]):
                    shown[image] = (node, unresolved)


def _collect_images(
    rules: dict[str, Any], pipeline: _Pipeline, known: dict[str, str], images: _Images
) -> None:
    """Images the pipeline runs, by the file that writes them. Each job that runs is resolved as
    GitLab merges it: its definitions in every file, the templates it extends, and `default`
    unless it does not inherit it, with the variables it sees (its own, those of the templates it
    extends, and the pipeline's it inherits). Templates no job extends, and `default` images no
    job takes, are read as written, with the pipeline's variables."""
    definitions = _definitions(pipeline, rules)
    keys_memo: dict[tuple[str, _Path], _Resolved] = {}
    vars_memo: dict[str, tuple[dict[str, str], _VarState]] = {}
    add = images.add
    default: dict[str, _Resolved] = {}  # key -> the `default` value that wins, merged key by key
    for key, path in _IMAGE_PATHS:
        for file in reversed(pipeline.merge_order()):
            here = _at(value(file.root, "default"), path)
            if here is not None:
                default[key] = (file.rel, here[0])
                break
    reached: set[str] = set()  # templates and jobs some running job extends
    taken: set[str] = set()  # `default` keys some running job takes
    plain = _plain(definitions)
    for name in definitions:
        if name.startswith("."):
            continue  # a template: read through the jobs that extend it
        _extended(name, definitions, reached, 0)
        inherit_default = _job_key(name, ("inherit", "default"), definitions, keys_memo, 0)
        inherit_variables = _job_key(name, ("inherit", "variables"), definitions, keys_memo, 0)
        trigger = _triggers(name, plain, set(), 0)  # it runs no image, but uses what it extends
        variables = {
            **_inherited_variables(known, inherit_variables[1] if inherit_variables else None),
            **_job_variables(name, definitions, vars_memo, 0)[0],
        }
        for key, path in _IMAGE_PATHS:
            resolved = _job_key(name, path, definitions, keys_memo, 0)
            setting = inherit_default[1] if inherit_default else None
            if resolved is None and default.get(key) and _inherit_allows(setting, key):
                resolved = default[key]
                if not trigger:  # jobs from includes not read may still run it
                    taken.add(key)
            if resolved is not None and resolved[1] is not None and not trigger:
                add(resolved[0], _key_images(key, resolved[1]), variables)
    for file in pipeline.files:
        add(file.rel, _image_nodes(file.root), known)  # the old top-level `image` and `services`
        keys = [key for key in _IMAGE_KEYS if key not in taken]
        add(file.rel, _image_nodes(value(file.root, "default"), keys), known)
        for name, template in _jobs_and_templates(file.root, rules):
            if name.startswith(".") and name not in reached:
                own = _values(value(template, "variables"))
                add(file.rel, _image_nodes(template), {**known, **own})


def _plain(definitions: _Definitions) -> dict[str, list[yaml.Node]]:
    return {name: [d for _, d in defs] for name, defs in definitions.items()}


def _image_finding(
    ctx: CheckContext, rel: str, shown: dict[str, tuple[yaml.Node, bool]]
) -> Finding:
    first = min((node for node, _ in shown.values()), key=line)
    names = [
        f"{name} (set by a variable not in the file)" if unresolved else name
        for name, (_, unresolved) in shown.items()
    ]
    floating = sum(1 for name in shown if _floating(name))
    also = f" {floating} of them use `latest` or no tag." if floating else ""
    return ctx.finding(
        rule_id="gitlab-image-not-pinned",
        title="Container images not pinned by digest",
        message=f"{rel} runs image(s) {_names(names)} by tag, not by digest: a tag can "
        f"be pushed again with other contents, and the job then runs them.{also}",
        severity=Severity.LOW,
        tool=TOOL,
        locations=[Location(path=rel, start_line=line(first))],
        classifications=[cwe(829)],
        remediation="Pin each image as `name@sha256:<digest>` (keep the tag in a comment) and "
        "update the digest deliberately; avoid image names built from variables.",
    )


def _inherited_variables(known: dict[str, str], setting: yaml.Node | None) -> dict[str, str]:
    """The pipeline's variables a job with this `inherit: variables` setting sees (false drops
    them, a list keeps the names it gives)."""
    return {name: text for name, text in known.items() if _inherit_allows(setting, name)}


def _inherit_allows(setting: yaml.Node | None, name: str) -> bool:
    """Whether an `inherit: default` or `inherit: variables` setting keeps `name` (false drops
    everything, a list keeps what it gives)."""
    if isinstance(setting, yaml.SequenceNode):
        return name in {scalar(item) for item in setting.value}
    return (scalar(setting) or "true").strip().lower() != "false"


def _floating(image: str) -> bool:
    last = image.rsplit("/", 1)[-1].split("@", 1)[0]
    return ":" not in last or last.rsplit(":", 1)[1] == "latest"


# --- credentials --------------------------------------------------------------------------------


def _credential_findings(ctx: CheckContext, rules: dict[str, Any], file: _File) -> list[Finding]:
    wanted = re.compile(rules["credential_names"], re.IGNORECASE)
    excluded = re.compile(rules["not_credential_names"], re.IGNORECASE)
    setting = re.compile(rules["not_credential_values"])
    mappings: list[yaml.Node | None] = [value(file.root, "variables")]
    owners = [job for _, job in _jobs_and_templates(file.root, rules)]
    default = value(file.root, "default")
    for owner in [value(file.root, "workflow"), *owners]:
        listed = value(owner, "rules")  # rule conditions are not evaluated
        for rule in listed.value if isinstance(listed, yaml.SequenceNode) else []:
            mappings.append(value(rule, "variables"))
    for owner in [*owners, *([default] if default is not None else [])]:
        mappings.append(value(owner, "variables"))
        services = value(owner, "services")
        for service in services.value if isinstance(services, yaml.SequenceNode) else []:
            mappings.append(value(service, "variables"))
    seen: set[int] = set()
    named: dict[str, yaml.Node] = {}
    for mapping in mappings:
        for name, (key, text, expands) in _variables(mapping).items():
            if id(key) in seen:
                continue
            seen.add(id(key))
            literal = (text or "").strip()
            if (
                literal
                and not (expands and _VARIABLE.search(literal.replace(_ESCAPED, "")))
                and not setting.fullmatch(literal)
                and wanted.search(name)
                and not excluded.search(name)
            ):
                named.setdefault(name, key)
    if not named:
        return []
    first = min(named.values(), key=line)
    return [
        ctx.finding(
            rule_id="gitlab-variable-credential",
            title="Credential written in pipeline variables",
            message=f"{file.rel} sets variable(s) {_names(list(named))} to a value written in the "
            "file: anyone who can read the repository can read it. A throwaway password for a "
            "test service may be acceptable; anything that reaches a real system is not.",
            severity=Severity.MEDIUM,
            tool=TOOL,
            locations=[Location(path=file.rel, start_line=line(first))],
            classifications=[cwe(798)],
            remediation="Store the value as a masked (and protected) CI/CD variable in the "
            "project settings, or in a secrets manager, and rotate it if it was ever real.",
        )
    ]


# --- timeouts -----------------------------------------------------------------------------------


def _timeout_findings(
    ctx: CheckContext, rules: dict[str, Any], pipeline: _Pipeline, done: set[str]
) -> list[Finding]:
    definitions: dict[str, list[yaml.Node]] = {}
    where: dict[str, tuple[str, yaml.Node]] = {}  # job -> (file, key node) of its first definition
    default_set = False
    for file in pipeline.merge_order():  # a later definition overrides an earlier one's keys
        default_set = default_set or not _unset(value(value(file.root, "default"), "timeout"))
        for name, _, val in items(file.root):
            if name in set(rules["not_jobs"]) or not isinstance(val, yaml.MappingNode):
                continue
            definitions.setdefault(name, []).append(val)
    for file in pipeline.files:  # reported where the job first appears, the pipeline file first
        for name, key, _ in items(file.root):
            if name in definitions:
                where.setdefault(name, (file.rel, key))
    untimed: dict[str, list[tuple[str, yaml.Node]]] = {}
    memo: dict[str, str | None] = {}
    for name in definitions:
        if name.startswith(".") or _triggers(name, definitions, set(), 0):
            continue  # a hidden template, or a trigger job (it has no timeout of its own)
        if _timed(name, definitions, memo, 0) in ("null", "absent"):
            rel, key = where[name]
            untimed.setdefault(rel, []).append((name, key))
    found: list[Finding] = []
    for rel, jobs in untimed.items():
        if rel in done:
            continue
        done.add(rel)
        names = [name for name, _ in jobs]
        also = (
            " Files it includes from other projects or templates were not read and may set it."
            if pipeline.remote
            else ""
        )
        if default_set:
            also += (
                " The `default` timeout applies to jobs only where GitLab's "
                "`ci_default_timeout_inheritance` feature flag is on (off by default)."
            )
        found.append(
            ctx.finding(
                rule_id="gitlab-job-no-timeout",
                title="Jobs without a timeout",
                message=f"{rel}: job(s) {_names(names)} set no `timeout`, so they run up "
                "to the project's timeout (a setting outside the repository, 60 minutes unless "
                f"changed).{also}",
                severity=Severity.LOW,
                tool=TOOL,
                locations=[Location(path=rel, start_line=line(jobs[0][1]))],
                classifications=[cwe(400)],
                remediation="Set `timeout:` on each job (or under `default:`) to a little above "
                "its usual run time.",
            )
        )
    return found


def _effective(definitions: list[yaml.Node], key: str) -> yaml.Node | None:
    """A key of a job defined in several files: the last definition that sets it wins."""
    found = None
    for definition in definitions:
        found = value(definition, key) or found
    return found


def _triggers(
    name: str, definitions: dict[str, list[yaml.Node]], seen: set[str], depth: int
) -> bool:
    """Whether the job is a trigger job: it sets `trigger`, or the last parent in `extends` that
    decides it does (`trigger: null` drops one an earlier parent brings in)."""
    return bool(_trigger(name, definitions, seen, depth))


def _trigger(
    name: str, definitions: dict[str, list[yaml.Node]], seen: set[str], depth: int
) -> bool | None:
    """True or False when the job or a parent sets `trigger` (null is False), None when none does
    (each name read once)."""
    if name in seen or name not in definitions or depth > MAX_EXTENDS:
        return None
    seen.add(name)
    defs = definitions[name]
    own = _effective(defs, "trigger")
    if own is not None:
        return not _unset(own)
    parents = _effective(defs, "extends")
    listed = parents.value if isinstance(parents, yaml.SequenceNode) else [parents]
    for parent in reversed([scalar(node) for node in listed]):
        found = _trigger(parent, definitions, seen, depth + 1) if parent else None
        if found is not None:
            return found
    return None


def _timed(
    name: str,
    definitions: dict[str, list[yaml.Node]],
    memo: dict[str, str | None],
    depth: int,
) -> str | None:
    """The job's effective timeout: 'set', 'null' (an explicit null, which drops an inherited
    one), 'absent', or None when a parent that decides it is not in the files read (it may come
    from an include), `extends` loops, or the chain is longer than GitLab allows. Each name is
    resolved once, so shared ancestors cost nothing more."""
    if name in memo:
        return memo[name]
    if name not in definitions or depth > MAX_EXTENDS:
        return None
    memo[name] = None  # in progress: a loop back to it is unknown
    defs = definitions[name]
    own = _effective(defs, "timeout")
    result: str | None = "absent"
    if own is not None:
        result = "null" if _unset(own) else "set"
    else:
        parents = _effective(defs, "extends")
        listed = parents.value if isinstance(parents, yaml.SequenceNode) else [parents]
        # A later parent wins: the last one that has the key (set or null) decides.
        for parent in reversed(listed):
            parent_name = scalar(parent)
            if not parent_name:
                continue
            found = _timed(parent_name, definitions, memo, depth + 1)
            if found != "absent":
                result = found
                break
    memo[name] = result
    return result


# --- shared -------------------------------------------------------------------------------------


def _short(text: str) -> str:
    return text if len(text) <= _SHOWN else text[:_SHOWN] + "..."


def _names(names: Sequence[str]) -> str:
    shown = ", ".join(_short(n) for n in names[:_LISTED])
    more = len(names) - _LISTED
    return shown + (f" and {more} more" if more > 0 else "")


def _evidence(
    ctx: CheckContext, rules: dict[str, Any], source: str, here: Location, snippet: str
) -> Evidence:
    return ctx.evidence(
        f"Pipeline value; rule per {rules['sources'][source]} (read {rules['read']})",
        location=here,
        snippet=snippet[:200],
    )


def _unreadable(ctx: CheckContext, rel: str, why: str) -> Finding:
    return ctx.finding(
        rule_id="gitlab-ci-unreadable",
        title="Pipeline file not read",
        message=f"{rel} was not read: {why}.",
        severity=Severity.LOW,
        tool=TOOL,
        locations=[Location(path=rel)],
    )
