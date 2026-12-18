"""GitHub Actions workflows: unpinned actions, token permissions, untrusted checkouts, timeouts.

Reads ``.github/workflows/*.yml`` as YAML (nothing is run) and reports, with the GitHub page each
rule follows (``data/ci-workflows.yaml``):

- third-party actions and reusable workflows not pinned to a commit SHA, and secrets passed to
  them (from the step, the job or the workflow);
- ``permissions: write-all``, and workflows that leave the token's permissions to the repository
  or organisation default;
- a ``pull_request_target`` or ``workflow_run`` workflow that checks out the pull request's code;
- jobs without ``timeout-minutes`` (GitHub cancels them after 360 minutes).
"""

from __future__ import annotations

import fnmatch
import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import cache
from importlib.resources import files
from typing import Any, ClassVar

import yaml
from pydantic import ValidationError

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Evidence, Finding, Location, Severity, ToolInfo
from assayly.packs.app._tools import cwe, iter_files
from assayly.packs.app._yaml_nodes import expanded_size, get, items, line, scalar, scalar_node

TOOL = ToolInfo(name="assayly", version=__version__)
MAX_BYTES = 1_000_000
_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_MAJOR = re.compile(r"v?(\d{1,6})(?:\.\d+)*")  # longer is not a real version: read as unknown
_SECRET = re.compile(r"(?<![\w.])secrets\s*\.\s*([A-Za-z_][A-Za-z0-9_-]*)", re.IGNORECASE)
_ALL_SECRETS = re.compile(r"\btoJSON\s*\(\s*secrets\s*\)", re.IGNORECASE)
_INDEX = re.compile(r"\[\s*'([^'\]]*)'\s*\]|\[\s*\"([^\"\]]*)\"\s*\]")
_LITERAL = re.compile(r"'(?:[^']|'')*'")  # an expression string ('' escapes a quote)
_NULL = {"", "~", "null", "Null", "NULL"}
_SHOWN = 200  # longest value quoted in a message


def _dotted(text: str) -> str:
    """``x['y']`` index access read as ``x.y``."""
    return _INDEX.sub(lambda m: "." + (m.group(1) or m.group(2) or ""), text)


def _short(text: str) -> str:
    return text if len(text) <= _SHOWN else text[:_SHOWN] + "..."


def expressions(text: str) -> list[str]:
    """The bodies of ``${{ ... }}`` expressions, with ``['x']`` index access read as ``.x`` and
    string literals emptied.

    Split on the opening marker so that unclosed markers cost linear time.
    """
    out: list[str] = []
    for part in text.split("${{")[1:]:
        end = part.find("}}")
        if end >= 0:
            # Index access first (`secrets['X']` names a secret), then drop string literals.
            out.append(_LITERAL.sub("''", _dotted(part[:end])))
    return out


@cache
def load_rules() -> dict[str, Any]:
    text = (files("assayly.packs.app") / "data" / "ci-workflows.yaml").read_text(encoding="utf-8")
    data: dict[str, Any] = yaml.safe_load(text)
    return data


def is_workflow(rel: str, patterns: list[str]) -> bool:
    parts = rel.split("/")
    for pattern in patterns:
        wanted = pattern.split("/")
        if len(parts) >= len(wanted) and all(
            fnmatch.fnmatchcase(part, want)
            for part, want in zip(parts[-len(wanted) :], wanted, strict=True)
        ):
            return True
    return False


class _Unreadable(Exception):
    pass


def _root(text: str) -> yaml.MappingNode:
    budget = 2 * len(text) + 10_000
    try:
        node = yaml.compose(text)
        too_big = node is not None and expanded_size(node, {}, budget) > budget
    except yaml.YAMLError as error:
        raise _Unreadable("not valid YAML (or more than one document)") from error
    except RecursionError as error:
        raise _Unreadable("nested too deeply") from error
    if node is None:
        raise _Unreadable("empty")
    if too_big:
        raise _Unreadable("YAML aliases expand too far")
    if not isinstance(node, yaml.MappingNode):
        raise _Unreadable("the top level is not a mapping")
    return node


@dataclass
class _Workflow:
    rel: str
    root: yaml.MappingNode
    locked: bool  # a dependency lockfile sits next to the workflow
    triggers: set[str] = field(default_factory=set)


class CiWorkflowsCheck(Check):
    id = "app.ci-workflows"
    report_rules, report_covers = declared_rules("assayly.packs.app", id)
    title = "GitHub Actions workflow hardening"
    description: ClassVar[str] = (
        "Reports GitHub Actions workflows with actions not pinned to a commit SHA, secrets passed "
        "to them, broad or default token permissions, pull request code checked out by privileged "
        "triggers, and jobs without a timeout."
    )
    reports_inputs: ClassVar[bool] = True

    def __init__(self, rules: dict[str, Any] | None = None) -> None:
        self._rules = rules

    def run(self, ctx: CheckContext) -> list[Finding]:
        rules = self._rules or load_rules()
        findings: list[Finding] = []
        skip = set(rules["skip_dirs"])  # copies of other projects' workflows
        for path in iter_files(ctx.target):
            rel = path.relative_to(ctx.target).as_posix()
            if not is_workflow(rel, rules["files"]) or skip & set(rel.split("/")[:-1]):
                continue
            try:
                Location(path=rel)
            except ValidationError:  # a name the report cannot hold
                continue
            ctx.note_input(rel)
            try:
                if path.stat().st_size > MAX_BYTES:
                    raise _Unreadable("larger than 1 MB")
                root = _root(path.read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeDecodeError):
                findings.append(_unreadable(ctx, rel, "cannot be read as UTF-8 text"))
                continue
            except _Unreadable as error:
                findings.append(_unreadable(ctx, rel, str(error)))
                continue
            locked = (path.parent / rules["pinning"]["lockfile"]).is_file()
            workflow = _Workflow(rel, root, locked, _triggers(get(root, "on")))
            findings.extend(_workflow_findings(ctx, rules, workflow))
        return findings


def _triggers(node: yaml.Node | None) -> set[str]:
    if isinstance(node, yaml.ScalarNode):
        return {node.value}
    if isinstance(node, yaml.SequenceNode):
        return {v for v in (scalar(n) for n in node.value) if v}
    return {key for key, _, _ in items(node)}


def _workflow_findings(
    ctx: CheckContext, rules: dict[str, Any], workflow: _Workflow
) -> list[Finding]:
    root = workflow.root
    jobs = [job for job in items(get(root, "jobs")) if isinstance(job[2], yaml.MappingNode)]
    found: list[Finding] = []
    found.extend(_permissions(ctx, rules, workflow, jobs))
    found.extend(_pinning(ctx, rules, workflow, jobs))
    found.extend(_untrusted_checkout(ctx, rules, workflow, jobs))
    untimed = [
        (name, key)
        for name, key, job in jobs
        if _runs_steps(job) and _unset(get(job, "timeout-minutes"))
    ]
    if untimed:
        found.append(_no_timeout(ctx, rules, workflow.rel, untimed))
    return found


def _unset(node: yaml.Node | None) -> bool:
    return node is None or (isinstance(node, yaml.ScalarNode) and node.value in _NULL)


def _runs_steps(job: yaml.Node) -> bool:
    """A job that runs on a runner (a job that only calls a reusable workflow cannot set a
    timeout)."""
    return isinstance(job, yaml.MappingNode) and get(job, "uses") is None


# --- permissions ----------------------------------------------------------------------------------


def _permissions(
    ctx: CheckContext,
    rules: dict[str, Any],
    workflow: _Workflow,
    jobs: list[tuple[str, yaml.Node, yaml.Node]],
) -> list[Finding]:
    found: list[Finding] = []
    top = get(workflow.root, "permissions")
    inheriting = [(name, key) for name, key, job in jobs if get(job, "permissions") is None]
    if top is not None and scalar(top) == "write-all" and inheriting:
        found.append(_write_all(ctx, rules, workflow.rel, top, [n for n, _ in inheriting]))
    broad: dict[int, tuple[yaml.Node, list[str]]] = {}  # an aliased value is one finding
    for name, _, job in jobs:
        perms = get(job, "permissions")
        if perms is not None and scalar(perms) == "write-all":
            broad.setdefault(id(perms), (perms, []))[1].append(name)
    for perms, names in broad.values():
        found.append(_write_all(ctx, rules, workflow.rel, perms, names))
    if top is None and inheriting:
        found.append(_default_permissions(ctx, rules, workflow.rel, inheriting))
    return found


def _write_all(
    ctx: CheckContext, rules: dict[str, Any], rel: str, node: yaml.Node, jobs: list[str]
) -> Finding:
    here = Location(path=rel, start_line=line(node))
    return ctx.finding(
        rule_id="ci-permissions-write-all",
        title="Workflow token with write access to everything",
        message=f"{rel} gives the GITHUB_TOKEN write access to every scope for job(s) "
        f"{_names(jobs)}: any step, or an action it runs, can push code, publish packages and "
        "change issues and releases.",
        severity=Severity.MEDIUM,
        tool=TOOL,
        locations=[here],
        evidence=[_evidence(ctx, rules, "workflow-syntax", here, "permissions: write-all")],
        classifications=[cwe(250)],
        remediation="Set `permissions: contents: read` at the top and grant each job only the "
        "write scopes it needs.",
    )


def _default_permissions(
    ctx: CheckContext,
    rules: dict[str, Any],
    rel: str,
    inheriting: list[tuple[str, yaml.Node]],
) -> Finding:
    names = [name for name, _ in inheriting]
    return ctx.finding(
        rule_id="ci-permissions-default",
        title="Workflow token permissions left to the repository default",
        message=f"{rel} sets no `permissions`, so job(s) {_names(names)} get the default the "
        "repository or organisation setting chooses: read and write to every scope under the "
        "permissive setting. The setting is not in the repository, so this needs review.",
        severity=Severity.LOW,
        tool=TOOL,
        locations=[Location(path=rel, start_line=line(inheriting[0][1]))],
        classifications=[cwe(250)],
        remediation="Set `permissions: contents: read` at the top of the workflow and grant "
        "write scopes per job.",
    )


# --- pinning and secrets --------------------------------------------------------------------------


@dataclass
class _Use:
    ref: str  # the `uses:` value
    node: yaml.Node
    reusable: bool  # a job-level call of a reusable workflow
    secret_nodes: list[yaml.Node]  # inputs where secrets passed to it are written
    inherits: bool = False  # a reusable workflow called with `secrets: inherit`
    # The workflow, job and step `env`, in that order: a later one overrides a name.
    env: tuple[yaml.Node | None, ...] = ()


def _unpinned(ref: str, trusted: list[str]) -> bool:
    if ref.startswith(("./", "docker://")) or "@" not in ref:
        return False
    name, version = ref.rsplit("@", 1)
    owner = name.split("/", 1)[0].lower()
    return owner not in trusted and not _SHA.fullmatch(version)


def _uses(root: yaml.Node, jobs: list[tuple[str, yaml.Node, yaml.Node]]) -> list[_Use]:
    found: list[_Use] = []
    shared = get(root, "env")
    for _, _, job in jobs:
        job_env = get(job, "env")
        call = scalar_node(get(job, "uses"))
        if call:
            given = get(job, "secrets")
            inherits = scalar(given) == "inherit"
            passed = [n for n in (None if inherits else given, get(job, "with")) if n is not None]
            found.append(_Use(call.value, call, True, passed, inherits))
        steps = get(job, "steps")
        for step in steps.value if isinstance(steps, yaml.SequenceNode) else []:
            uses = scalar_node(get(step, "uses"))
            if uses:
                passed = [n for n in (get(step, "with"),) if n is not None]
                env = (shared, job_env, get(step, "env"))
                found.append(_Use(uses.value, uses, False, passed, env=env))
    return found


_Env = dict[str | None, frozenset[str]]  # variable name -> secret names in its value


class _SecretReader:
    """Secret names passed to a use, read from ``${{ }}`` expressions only. Each node and each
    `env` mapping is read once. Only the current job's merged `env` and the last result are kept:
    the steps of a job come one after another, so they reuse them, and memory does not grow with
    the number of jobs or steps."""

    def __init__(self) -> None:
        self._nodes: dict[int, frozenset[str]] = {}
        self._envs: dict[int, _Env] = {}
        # The current job: its env layers' ids, merged env, names in it, and those sorted with
        # their digest (computed when first needed).
        self._job: tuple[tuple[int, ...], _Env, frozenset[str]] | None = None
        self._job_sorted: tuple[tuple[str, ...], bytes] | None = None
        self._last: tuple[tuple[object, ...], tuple[str, ...], bytes] | None = None

    def names(self, use: _Use) -> tuple[tuple[str, ...], bytes]:
        """Sorted names, and a digest that tells equal results apart without keeping them."""
        key = (use.inherits, tuple(map(id, use.secret_nodes)), tuple(map(id, use.env)))
        if self._last is None or self._last[0] != key:
            self._last = (key, *self._read(use))
        return self._last[1], self._last[2]

    def _read(self, use: _Use) -> tuple[tuple[str, ...], bytes]:
        extra: set[str] = {"all secrets"} if use.inherits else set()
        for node in use.secret_nodes:
            extra |= self._node(node)
        if not use.env:
            return _sorted(extra)
        *outer, step = use.env
        merged, base = self._base(tuple(outer))
        own = self._env(step)
        if any(merged.get(variable) for variable in own):
            # The step's `env` hides a variable that names secrets: merge it all again.
            names = set(extra)
            for found in {**merged, **own}.values():
                names |= found
            return _sorted(names)
        for found in own.values():
            extra |= found
        if extra <= base:  # most steps: the job's names, sorted once per job
            if self._job_sorted is None:
                self._job_sorted = _sorted(base)
            return self._job_sorted
        return _sorted(base | extra)

    def _base(self, layers: tuple[yaml.Node | None, ...]) -> tuple[_Env, frozenset[str]]:
        key = tuple(map(id, layers))
        if self._job is None or self._job[0] != key:
            merged: _Env = {}
            for layer in layers:  # a later layer overrides a variable by name
                merged.update(self._env(layer))
            self._job = (key, merged, frozenset().union(*merged.values()))
            self._job_sorted = None
        return self._job[1], self._job[2]

    def _node(self, node: yaml.Node) -> frozenset[str]:
        if id(node) not in self._nodes:
            here: set[str] = set()
            for text in _scalars(node):
                for body in expressions(text):
                    if _ALL_SECRETS.search(body):
                        here.add("all secrets")
                    here.update(_SECRET.findall(body))
            self._nodes[id(node)] = frozenset(here)
        return self._nodes[id(node)]

    def _env(self, node: yaml.Node | None) -> _Env:
        if node is None:
            return {}
        if id(node) not in self._envs:
            if isinstance(node, yaml.MappingNode):
                self._envs[id(node)] = {key: self._node(value) for key, _, value in items(node)}
            else:  # an expression: its names cannot be read, its secrets can
                self._envs[id(node)] = {None: self._node(node)}
        return self._envs[id(node)]


def _sorted(names: set[str] | frozenset[str]) -> tuple[tuple[str, ...], bytes]:
    ordered = tuple(sorted(names))
    return ordered, hashlib.sha256("\0".join(ordered).encode()).digest()


def _scalars(node: yaml.Node) -> list[str]:
    """Every scalar under ``node`` (the size was checked when the file was read)."""
    out: list[str] = []
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, yaml.ScalarNode):
            out.append(current.value)
        elif isinstance(current, yaml.SequenceNode):
            stack.extend(current.value)
        elif isinstance(current, yaml.MappingNode):
            stack.extend(v for _, v in current.value)
    return out


def _pinning(
    ctx: CheckContext,
    rules: dict[str, Any],
    workflow: _Workflow,
    jobs: list[tuple[str, yaml.Node, yaml.Node]],
) -> list[Finding]:
    trusted = rules["pinning"]["trusted_owners"]
    lines: dict[str, list[_Use]] = {}
    found: list[Finding] = []
    reader = _SecretReader()
    # A step shared through a YAML alias is one line, but each job may pass it other secrets.
    lined: set[int] = set()
    reported: set[tuple[int, bytes]] = set()  # (step id, names digest), not a copy per step
    for use in _uses(workflow.root, jobs):
        if not _unpinned(use.ref, trusted):
            continue
        if id(use.node) not in lined:
            lined.add(id(use.node))
            lines.setdefault(use.ref, []).append(use)
        secrets, digest = reader.names(use)
        if secrets and (id(use.node), digest) not in reported:
            reported.add((id(use.node), digest))
            found.append(_secret_to_unpinned(ctx, rules, workflow, use, secrets))
    for ref, uses in lines.items():
        found.append(_unpinned_finding(ctx, rules, workflow, ref, uses))
    return found


def _relaxed(workflow: _Workflow, use: _Use) -> bool:
    """A step action that a lockfile next to the workflow may lock (its format is not read)."""
    return workflow.locked and not use.reusable


def _unpinned_finding(
    ctx: CheckContext, rules: dict[str, Any], workflow: _Workflow, ref: str, uses: list[_Use]
) -> Finding:
    first = uses[0]
    here = Location(path=workflow.rel, start_line=line(first.node))
    kind = "reusable workflow" if first.reusable else "action"
    more = len(uses) - 1
    also = "" if more == 0 else f" It is used on {more} more line{'s' if more > 1 else ''}."
    relaxed = _relaxed(workflow, first)
    lockfile = (
        " A dependency lockfile sits next to the workflow and may lock it; check that it does."
        if relaxed
        else ""
    )
    return ctx.finding(
        rule_id="ci-action-unpinned",
        title="Third-party action not pinned to a commit SHA",
        message=f"{workflow.rel} runs the {kind} {_short(ref)!r} by a tag or branch: whoever "
        f"controls that repository can move the tag and run other code in this workflow, with its "
        f"token and secrets.{also}{lockfile}",
        severity=Severity.MEDIUM,
        tool=TOOL,
        locations=[here],
        evidence=[] if relaxed else [_evidence(ctx, rules, "secure-use", here, ref)],
        classifications=[cwe(829)],
        remediation="Pin it to the full commit SHA of the release (keep the tag in a comment), "
        "or adopt a workflow dependency lockfile for step actions.",
    )


def _secret_to_unpinned(
    ctx: CheckContext, rules: dict[str, Any], workflow: _Workflow, use: _Use, secrets: Sequence[str]
) -> Finding:
    here = Location(path=workflow.rel, start_line=line(use.node))
    relaxed = _relaxed(workflow, use)
    return ctx.finding(
        rule_id="ci-secret-to-unpinned-action",
        title="Secrets passed to an action not pinned to a commit SHA",
        message=f"{workflow.rel} gives {_names(secrets)} to {_short(use.ref)!r}, which is not "
        "pinned to a commit SHA: a moved tag would hand those secrets to whatever code it then "
        "points to."
        + (" A dependency lockfile sits next to the workflow and may lock it." if relaxed else ""),
        severity=Severity.HIGH,
        tool=TOOL,
        locations=[here],
        evidence=[] if relaxed else [_evidence(ctx, rules, "secure-use", here, use.ref)],
        classifications=[cwe(829)],
        remediation="Pin the action to a commit SHA, and pass it only the secrets it needs.",
    )


# --- pull request code under privileged triggers --------------------------------------------------


def _untrusted_checkout(
    ctx: CheckContext,
    rules: dict[str, Any],
    workflow: _Workflow,
    jobs: list[tuple[str, yaml.Node, yaml.Node]],
) -> list[Finding]:
    spec = rules["untrusted_checkout"]
    triggers = sorted(workflow.triggers & set(spec["triggers"]))
    if not triggers:
        return []
    named = [re.compile(p, re.IGNORECASE) for p in spec["named"]]
    other = [re.compile(p, re.IGNORECASE) for p in spec["other"]]
    commands = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in spec["commands"]]
    guards = [re.compile(p, re.IGNORECASE) for p in spec["guards"]]
    found: list[Finding] = []
    for _, _, job in jobs:
        job_guarded = _guarded(job, guards)
        steps = get(job, "steps")
        for step in steps.value if isinstance(steps, yaml.SequenceNode) else []:
            uses, run = scalar_node(get(step, "uses")), scalar_node(get(step, "run"))
            node: yaml.ScalarNode | None = None
            status: str | None = None
            if uses and uses.value.split("@", 1)[0].lower() == spec["action"]:
                inputs = get(step, "with")
                ref, repo = scalar(get(inputs, "ref")), scalar(get(inputs, "repository"))
                values = _dotted(" ".join(v for v in (ref, repo) if v))
                node, status = (
                    uses,
                    _checkout_status(uses.value, inputs, values, named, other, spec),
                )
            elif run:
                text = _dotted(run.value.replace("\\\n", " "))  # join continued lines
                node = run
                status = "review" if any(c.search(text) for c in commands) else None
            if status == "confirmed" and (job_guarded or _guarded(step, guards)):
                status = "review"  # fork pull requests may never reach this step
            if node is not None and status:
                found.append(_checkout_finding(ctx, rules, workflow.rel, node, triggers, status))
    return found


def _guarded(node: yaml.Node, guards: list[re.Pattern[str]]) -> bool:
    """An `if:` that compares the pull request's head repository (the usual same-repository
    guard)."""
    condition = _dotted(scalar(get(node, "if")) or "")
    return any(g.search(condition) for g in guards)


def _checkout_status(
    uses: str,
    inputs: yaml.Node | None,
    values: str,
    named: list[re.Pattern[str]],
    other: list[re.Pattern[str]],
    spec: dict[str, Any],
) -> str | None:
    """'confirmed', 'review', or None when the step does not check out pull request code."""
    is_named = any(p.search(values) for p in named)
    if not is_named and not any(p.search(values) for p in other):
        return None
    allow = (scalar(get(inputs, spec["allow_input"])) or "").strip()
    if allow.lower() == "true":
        return "confirmed" if is_named else "review"
    if "${{" in allow:  # an expression that may be true
        return "review"
    version = uses.rsplit("@", 1)[1] if "@" in uses else ""
    major = _MAJOR.fullmatch(version)
    if major is None:  # a SHA or a branch: the version cannot be read
        return "review"
    if int(major.group(1)) >= spec["refuses_from_major"]:
        return None  # checkout refuses fork code on these triggers
    return "confirmed" if is_named else "review"


def _checkout_finding(
    ctx: CheckContext,
    rules: dict[str, Any],
    rel: str,
    node: yaml.Node,
    triggers: list[str],
    status: str,
) -> Finding:
    here = Location(path=rel, start_line=line(node))
    return ctx.finding(
        rule_id="ci-untrusted-checkout",
        title="Pull request code checked out by a privileged workflow",
        message=f"{rel} runs on {', '.join(triggers)}, with the repository's token and secrets, "
        "and checks out the pull request's code: if a later step builds, tests or runs it, the "
        "pull request's author runs code with those privileges."
        + ("" if status == "confirmed" else " Whether it is the fork's code needs review."),
        severity=Severity.HIGH,
        tool=TOOL,
        locations=[here],
        evidence=(
            [_evidence(ctx, rules, "pull-request-target", here, triggers[0])]
            if status == "confirmed"
            else []
        ),
        classifications=[cwe(829)],
        remediation="Use the `pull_request` trigger, or keep the checked-out code as data that no "
        "step builds or runs; split privileged steps into a separate `workflow_run` job that reads "
        "only artifacts.",
    )


# --- timeouts -------------------------------------------------------------------------------------


def _no_timeout(
    ctx: CheckContext, rules: dict[str, Any], rel: str, untimed: list[tuple[str, yaml.Node]]
) -> Finding:
    names = [name for name, _ in untimed]
    here = Location(path=rel, start_line=line(untimed[0][1]))
    return ctx.finding(
        rule_id="ci-job-no-timeout",
        title="Jobs without a timeout",
        message=f"{rel}: job(s) {_names(names)} set no `timeout-minutes`, so a hung step runs "
        "(and bills) for up to 360 minutes before GitHub cancels it.",
        severity=Severity.LOW,
        tool=TOOL,
        locations=[here],
        evidence=[_evidence(ctx, rules, "workflow-syntax", here, ", ".join(names))],
        classifications=[cwe(400)],
        remediation="Set `timeout-minutes` on each job to a little above its usual run time.",
    )


# --- shared ---------------------------------------------------------------------------------------


def _names(names: Sequence[str]) -> str:
    shown = ", ".join(_short(n) for n in names[:10])
    return shown + (f" and {len(names) - 10} more" if len(names) > 10 else "")


def _evidence(
    ctx: CheckContext, rules: dict[str, Any], source: str, here: Location, snippet: str
) -> Evidence:
    return ctx.evidence(
        f"Workflow value; rule per {rules['sources'][source]} (read {rules['read']})",
        location=here,
        snippet=snippet[:200],
    )


def _unreadable(ctx: CheckContext, rel: str, why: str) -> Finding:
    return ctx.finding(
        rule_id="ci-workflow-unreadable",
        title="Workflow file not read",
        message=f"{rel} was not read: {why}.",
        severity=Severity.LOW,
        tool=TOOL,
        locations=[Location(path=rel)],
    )
