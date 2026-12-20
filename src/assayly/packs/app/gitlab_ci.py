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
from typing import Any, ClassVar

import yaml
from pydantic import ValidationError

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Evidence, Finding, Location, Severity, ToolInfo
from assayly.packs.app._tools import cwe, iter_files
from assayly.packs.app._yaml_nodes import expanded_size, get, items, line, scalar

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


# --- YAML merge keys ----------------------------------------------------------------------------


def _merged(node: yaml.Node | None) -> list[yaml.Node]:
    """The mappings a ``<<`` merge key brings in, first one first."""
    source = get(node, "<<")
    if isinstance(source, yaml.SequenceNode):
        return list(source.value)
    return [source] if source is not None else []


def value(node: yaml.Node | None, key: str, depth: int = 0) -> yaml.Node | None:
    """``key`` in a mapping, also through ``<<`` merge keys (the mapping's own key wins, then the
    first merged mapping that has it)."""
    found = get(node, key)
    if found is not None or depth > MAX_EXTENDS:
        return found
    for source in _merged(node):
        found = value(source, key, depth + 1)
        if found is not None:
            return found
    return None


def entries(node: yaml.Node | None, depth: int = 0) -> dict[str, tuple[yaml.Node, yaml.Node]]:
    """name -> (key node, value node) of a mapping, merge keys included."""
    out: dict[str, tuple[yaml.Node, yaml.Node]] = {}
    if depth > MAX_EXTENDS:
        return out
    for source in reversed(_merged(node)):  # an earlier merged mapping wins over a later one
        out.update(entries(source, depth + 1))
    for name, key, val in items(node):
        if name != "<<":
            out[name] = (key, val)
    return out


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
        the file that includes them), then the file itself, so a later file overrides."""
        by_rel = {file.rel: file for file in self.files}
        order: list[_File] = []
        stack: list[tuple[str, bool]] = [(self.rel, False)]
        while stack:
            rel, expanded = stack.pop()
            if expanded:
                if rel in by_rel:
                    order.append(by_rel[rel])
                continue
            stack.append((rel, True))
            stack.extend((child, False) for child in reversed(self.children.get(rel, [])))
        return order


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
        for path in iter_files(ctx.target):
            rel = path.relative_to(ctx.target).as_posix()
            if not is_pipeline(rel, rules["files"]) or skip & set(rel.split("/")[:-1]):
                continue
            pipeline = _Pipeline(rel)
            for file_rel, node, parent in _read_pipeline(ctx, rules, path, rel):
                if parent is not None:
                    pipeline.children.setdefault(parent, []).append(file_rel)
                if isinstance(node, Finding):
                    if file_rel not in done:
                        findings.append(node)
                    done.add(file_rel)
                    continue
                pipeline.files.append(_File(file_rel, node))
            pipeline.remote = any(
                kind != "local" for f in pipeline.files for kind, _, _ in _includes(f.root)
            )
            known = _known_variables(pipeline)
            for file in pipeline.files:
                if file.rel in done:
                    continue
                done.add(file.rel)
                findings.extend(_include_findings(ctx, rules, file))
                findings.extend(_image_findings(ctx, rules, file, known))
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
    ctx: CheckContext, rules: dict[str, Any], path: Path, rel: str
) -> Iterator[tuple[str, yaml.MappingNode | Finding, str | None]]:
    """The pipeline file, then the files it includes with ``include: local`` (also through other
    local files), each once, with the file that included it. Local paths start at the pipeline's
    project folder."""
    try:
        Location(path=rel)
    except ValidationError:  # a name the report cannot hold
        return
    target = ctx.target.resolve()
    base = path.parent
    queue: list[tuple[Path, str, str | None]] = [(path, rel, None)]
    seen = {rel}
    budget = rules["max_local_files"]
    while queue:
        current, current_rel, parent = queue.pop(0)
        node = _read(ctx, current, current_rel)
        yield current_rel, node, parent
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
                if found_rel in seen or len(seen) > budget:
                    continue
                seen.add(found_rel)
                queue.append((found, found_rel, current_rel))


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
    candidate = base / clean
    return [candidate] if candidate.is_file() else []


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
    """Top-level variables with a literal value, from every file of the pipeline, merged as GitLab
    merges the files (the pipeline file's own value wins over an included one)."""
    known: dict[str, str] = {}
    for file in pipeline.merge_order():
        for name, (_, text, _) in _variables(value(file.root, "variables")).items():
            if text is not None:
                known[name] = text
    return known


_IMAGE_KEYS = ("image", "services")


def _image_refs(
    owner: yaml.Node, variables: dict[str, str], keys: Sequence[str] = _IMAGE_KEYS
) -> Iterator[tuple[yaml.Node, str, bool]]:
    """(node, image as written or resolved, whether a variable could not be resolved)."""
    nodes: list[yaml.Node] = []
    image = value(owner, "image") if "image" in keys else None
    if image is not None:
        nodes.append(image)
    services = value(owner, "services") if "services" in keys else None
    if isinstance(services, yaml.SequenceNode):
        nodes.extend(services.value)
    for node in nodes:
        name = node if isinstance(node, yaml.ScalarNode) else value(node, "name")
        text = (scalar(name) or "").strip()
        if not text or name is None:
            continue
        resolved = _VARIABLE.sub(lambda m: variables.get(m.group(1), m.group(0)), text)
        yield name, resolved.strip(), "$" in resolved


def _image_findings(
    ctx: CheckContext, rules: dict[str, Any], file: _File, known: dict[str, str]
) -> list[Finding]:
    owners: list[tuple[yaml.Node, dict[str, str], Sequence[str]]] = [
        (file.root, known, _IMAGE_KEYS)
    ]
    default = value(file.root, "default")
    if default is not None:
        owners.append((default, known, _IMAGE_KEYS))
    for name, job in _jobs_and_templates(file.root, rules):
        if value(job, "trigger") is not None:
            continue  # a trigger job runs no image
        own = {
            k: v for k, (_, v, _) in _variables(value(job, "variables")).items() if v is not None
        }
        variables = {**known, **own}  # a job's variable wins over the pipeline's
        owners.append((job, variables, _IMAGE_KEYS))
        inherited = [key for key in _IMAGE_KEYS if value(job, key) is None and _inherits(job, key)]
        if default is not None and inherited and not name.startswith("."):
            owners.append((default, variables, inherited))  # the default image, as this job runs it
    seen: set[tuple[int, str]] = set()
    shown: dict[str, tuple[yaml.Node, bool]] = {}
    for owner, variables, keys in owners:
        for node, image, unresolved in _image_refs(owner, variables, keys):
            if (id(node), image) in seen:
                continue
            seen.add((id(node), image))
            if unresolved or not _DIGEST.search(image):
                shown.setdefault(image, (node, unresolved))
    if not shown:
        return []
    first = min((node for node, _ in shown.values()), key=line)
    names = [
        f"{name} (set by a variable not in the file)" if unresolved else name
        for name, (_, unresolved) in shown.items()
    ]
    floating = sum(1 for name in shown if _floating(name))
    also = f" {floating} of them use `latest` or no tag." if floating else ""
    return [
        ctx.finding(
            rule_id="gitlab-image-not-pinned",
            title="Container images not pinned by digest",
            message=f"{file.rel} runs image(s) {_names(names)} by tag, not by digest: a tag can "
            f"be pushed again with other contents, and the job then runs them.{also}",
            severity=Severity.LOW,
            tool=TOOL,
            locations=[Location(path=file.rel, start_line=line(first))],
            classifications=[cwe(829)],
            remediation="Pin each image as `name@sha256:<digest>` (keep the tag in a comment) and "
            "update the digest deliberately; avoid image names built from variables.",
        )
    ]


def _inherits(job: yaml.Node, key: str) -> bool:
    """Whether the job takes `key` from `default` (`inherit: default: false` or a list without it
    turns that off)."""
    setting = value(value(job, "inherit"), "default")
    if isinstance(setting, yaml.SequenceNode):
        return key in {scalar(item) for item in setting.value}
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
    """Whether the job, or a job it extends, sets `trigger` (each name read once)."""
    if name in seen or name not in definitions or depth > MAX_EXTENDS:
        return False
    seen.add(name)
    defs = definitions[name]
    if _effective(defs, "trigger") is not None:
        return True
    parents = _effective(defs, "extends")
    listed = parents.value if isinstance(parents, yaml.SequenceNode) else [parents]
    return any(
        _triggers(parent, definitions, seen, depth + 1)
        for parent in (scalar(node) for node in listed)
        if parent
    )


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
