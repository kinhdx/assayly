"""Scheduled jobs declared in a project, read from local files.

Formats checked against vendor documentation on 2026-12-01:

- GitHub Actions: ``.github/workflows/*.yml|yaml``, ``on.schedule[].cron`` with an optional IANA
  ``timezone`` beside it (UTC by default);
- Vercel: ``vercel.json`` ``crons[]`` (``path``, ``schedule``; UTC) and the newer
  ``schedules.<name>`` (``schedule``, ``timezone``, one of ``path``/``function``/``topic``);
- Cloudflare Workers: ``wrangler.toml|json|jsonc`` ``triggers.crons`` and
  ``env.<name>.triggers.crons``; day of week numbered 1-7 from Sunday; UTC;
- Kubernetes: ``kind: CronJob`` documents (``spec.schedule``, ``spec.timeZone``, container
  ``image``/``command``/``args``) in any YAML file;
- crontab files (``crontab``, ``*.cron``, ``*.crontab``, files in a ``cron.d`` directory, which
  carry a user field), with ``CRON_TZ=`` lines.

Render, Netlify and Supabase Cron are read by ``_automation_hosted`` (checked 2026-12-25).

Nothing is executed. Job definitions and the local files they call are kept in memory only to
look for model names; outputs carry no command arguments, environment values or URLs.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import re
import shlex
import stat
import tomllib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path, PurePosixPath
from typing import Any

import yaml
from pydantic import ValidationError

from assayly.models import AutomationSource, Location
from assayly.packs.ai import _cron
from assayly.packs.ai._jsonc import load_jsonc
from assayly.packs.ai._mcp_sources import MAX_BYTES
from assayly.packs.app._tools import iter_files, relative_path
from assayly.packs.app._yaml_nodes import expanded_size

# A script path named in a command: `scripts/digest.py`, `./bin/run.sh`, `/app/jobs/x.js`.
_SCRIPT = re.compile(
    r"(?<![\w$@:/.-])((?:\.{0,2}/)?[\w@.-]+(?:/[\w@.-]+)*\.(?:py|[cm]?[jt]sx?|sh|rb|go|php))\b"
)
_JS_IMPORT = re.compile(
    r"""(?:\bfrom\s+|\bimport\s+|\brequire\(\s*|\bimport\(\s*)["'](\.{1,2}/[^"'\s]+)["']"""
)
# [ \t] rather than \s at line starts: \s also crosses newlines, which makes a search over a
# file of blank lines quadratic.
_PY_IMPORT = re.compile(r"^[ \t]*from[ \t]+(\.+)(\w[\w.]*)?[ \t]+import\s", re.MULTILINE)
_CRONJOB = re.compile(r"(?m)^[ \t]*kind[ \t]*:[ \t]*[\"']?CronJob\b")
_IMPORT_SUFFIXES = ("", ".ts", ".js", ".mjs", ".cjs", ".tsx", ".jsx", "/index.ts", "/index.js")
# Read by the cron daemon itself, not by the job: they do not change what runs.
_CRON_DAEMON_VARIABLES = {"MAILTO", "MAILFROM", "CRON_TZ", "RANDOM_DELAY"}
_ZONE = re.compile(r"[A-Za-z0-9_+\-/]{1,64}")  # IANA names; anything else is not echoed
MAX_SCRIPT_COMPONENTS = 8  # trailing path components tried for an absolute script path
MAX_SCRIPTS = 20  # scripts followed per command
MAX_IMPORTS = 50  # relative imports followed per file
MAX_LABEL = 120  # characters of a name or "what runs" kept in the report
MAX_COMMAND = 10_000  # characters of a container command line searched for scripts
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")  # crontab allows spaces around =

Text = tuple[str, str]  # (target-relative path, contents)


@dataclass
class Job:
    """One scheduled job. ``texts`` and ``key`` stay in memory: they may hold secrets."""

    source: AutomationSource
    name: str
    location: Location
    schedules: list[str]
    dialect: _cron.Dialect = _cron.CRONTAB
    # Time zone of each schedule, for comparing clock times (None: not declared). Defaults to
    # ``timezone`` for every schedule.
    zones: list[str | None] | None = None
    timezone: str | None = None
    runs: str | None = None
    key: str | None = None  # what runs, normalised, to spot duplicate jobs
    texts: list[str] = field(default_factory=list)
    suspended: bool = False  # declared but not scheduled (Kubernetes spec.suspend)

    def schedule_zones(self) -> list[str | None]:
        return self.zones if self.zones is not None else [self.timezone] * len(self.schedules)

    @property
    def id(self) -> str:
        return f"{self.location.path}#{self.name}"


@dataclass(frozen=True)
class Unreadable:
    location: Location
    reason: str


@dataclass
class Found:
    jobs: list[Job] = field(default_factory=list)
    unreadable: list[Unreadable] = field(default_factory=list)
    inputs: list[str] = field(default_factory=list)  # schedule files read (any YAML: CronJobs)


class _Invalid(ValueError):
    """The file has a known format but cannot be parsed. Messages never quote the file."""


@dataclass
class _Context:
    """State of one run: the target and what was read from it. Nothing outlives the run, so no
    file text is kept or shared between audits."""

    target: Path
    texts: dict[str, str | None] = field(default_factory=dict)  # target-relative path -> text
    contents: dict[tuple[str, ...], list[str]] = field(default_factory=dict)
    words: dict[int, frozenset[str]] = field(default_factory=dict)  # id(text) -> identifiers
    imports: dict[str, list[Text]] = field(default_factory=dict)  # path -> files it imports
    # Directory of each netlify.toml -> what it says about functions (None: not readable).
    netlify: dict[str, Any] = field(default_factory=dict)


Reader = Callable[[_Context, str, str, int], list[Job]]  # run, path, text, job budget


MAX_JOBS = 1000  # per run; keeps a target with huge crontab files from exhausting the audit


def find_jobs(target: Path) -> Found:
    from assayly.packs.ai import _automation_hosted as hosted  # it builds on this module

    found = Found()
    ctx = _Context(target)
    functions: list[str] = []  # files that may be Netlify functions
    migrations: list[str] = []  # Supabase migrations
    for path in iter_files(target):
        rel = path.relative_to(target).as_posix()
        try:
            Location(path=rel)
        except ValidationError:  # a name the report cannot hold (such as one with ":")
            continue
        if rel.endswith(hosted.NETLIFY_SUFFIXES):
            functions.append(rel)
        elif hosted.is_migration(rel):
            migrations.append(rel)
        reader = _reader_for(rel)
        if reader is None:
            continue
        if reader is not _kubernetes:  # any YAML file may hold a CronJob: counted if it does
            found.inputs.append(rel)
        try:
            # The budget stops a reader before it loads the files of jobs past the limit.
            jobs = reader(ctx, rel, _read_text(path), MAX_JOBS - len(found.jobs) + 1)
        except _Invalid as exc:
            if reader is not _kubernetes:  # every YAML file is a candidate; stay quiet for those
                found.unreadable.append(Unreadable(Location(path=rel), str(exc)))
            continue
        except RecursionError:  # deep nesting reached through aliases while comparing
            found.unreadable.append(Unreadable(Location(path=rel), "nested too deeply"))
            continue
        except (TypeError, AttributeError, ValueError):  # an unexpected shape in untrusted input
            found.unreadable.append(Unreadable(Location(path=rel), "unexpected structure"))
            continue
        if reader is _kubernetes and jobs:
            found.inputs.append(rel)
        if not _add(found, rel, jobs):
            return found
    # Jobs that take more than one file to read: a function's own schedule counts only when its
    # netlify.toml sets none, and migrations are replayed in order.
    unread: list[str] = []  # migrations of a project with cron jobs that could not be read
    later: list[Callable[[], list[tuple[str, Job]]]] = [
        lambda: hosted.netlify_inline(ctx, functions, MAX_JOBS - len(found.jobs) + 1),
        lambda: hosted.pg_cron(
            ctx, migrations, found.inputs, unread, MAX_JOBS - len(found.jobs) + 1
        ),
    ]
    for read in later:
        by_file: dict[str, list[Job]] = {}
        for rel, job in read():
            by_file.setdefault(rel, []).append(job)
        full = False
        for rel, jobs in by_file.items():
            if not hosted.is_migration(rel):  # migrations were counted as they were replayed
                found.inputs.append(rel)
            if not _add(found, rel, jobs):
                full = True
                break
        if full:  # the limit of jobs was reached; what could not be read is still reported
            break
    found.unreadable.extend(
        Unreadable(
            Location(path=rel),
            "cannot be read (not UTF-8 text, or over 1 MB); cron jobs it changes or removes "
            "are listed as the earlier migrations left them",
        )
        for rel in unread
    )
    return found


def _add(found: Found, rel: str, jobs: list[Job]) -> bool:
    """Add one file's jobs; False once the limit of jobs per run is reached."""
    room = MAX_JOBS - len(found.jobs)
    if len(jobs) > room:
        found.unreadable.append(
            Unreadable(
                Location(path=rel),
                f"more than {MAX_JOBS} jobs in the target; the rest were not analysed",
            )
        )
        found.jobs.extend(_unique_names(jobs[: max(room, 0)]))
        return False
    found.jobs.extend(_unique_names(jobs))
    return True


def _unique_names(jobs: list[Job]) -> list[Job]:
    """Give jobs of one file distinct names, so their ids (``<file>#<name>``) are unique."""
    taken: set[str] = set()
    for job in jobs:
        name, count = job.name, 1
        while name in taken:
            count += 1
            suffix = f" ({count})"
            name = (_label(job.name[: MAX_LABEL - len(suffix)]) or "") + suffix  # stays bounded
        job.name = name
        taken.add(name)
    return jobs


def _reader_for(rel: str) -> Reader | None:
    from assayly.packs.ai import _automation_hosted as hosted

    path = PurePosixPath(rel)
    name = path.name
    if path.parent == PurePosixPath(".github/workflows") and name.endswith((".yml", ".yaml")):
        return _github
    if name == "vercel.json":
        return _vercel
    if name == "render.yaml":  # before the other YAML files: they are tried as Kubernetes
        return hosted.render
    if name == "netlify.toml":
        return hosted.netlify
    if name in {"wrangler.toml", "wrangler.json", "wrangler.jsonc"}:
        return _cloudflare
    if name == "crontab" or name.endswith((".cron", ".crontab")):
        return _crontab
    if path.parent.name == "cron.d" and "." not in name:  # cron skips names with dots there
        return _crontab
    if name.endswith((".yml", ".yaml")):
        return _kubernetes
    return None


def _read_text(path: Path) -> str:
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):  # a FIFO or device would block the read
            raise _Invalid("not a regular file")
        if info.st_size > MAX_BYTES:
            raise _Invalid(f"larger than {MAX_BYTES // 1_000_000} MB")
        return path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise _Invalid("cannot be read") from exc
    except UnicodeDecodeError as exc:
        raise _Invalid("not UTF-8 text") from exc


def _load(text: str, syntax: str) -> Any:
    try:
        if syntax == "toml":
            return tomllib.loads(text)
        if syntax == "jsonc":
            return load_jsonc(text)
        if syntax == "json":
            return json.loads(text)
        documents = _yaml_documents(text)
        if len(documents) > 1:
            raise _Invalid("more than one YAML document")
        return documents[0][1] if documents else None
    except _Invalid:
        raise
    except RecursionError as exc:
        raise _Invalid("nested too deeply") from exc
    except tomllib.TOMLDecodeError as exc:
        raise _Invalid("invalid TOML") from exc
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        raise _Invalid(
            f"invalid YAML near line {mark.line + 1}" if mark else "invalid YAML"
        ) from exc
    except ValueError as exc:  # JSON and JSONC errors; PyYAML raises it for impossible dates
        raise _Invalid(f"invalid {'YAML' if syntax == 'yaml' else syntax.upper()}") from exc


class _Lines:
    """A file's lines, split once, for finding where an entry is (``line_of`` splits per call)."""

    def __init__(self, text: str, first: int = 1) -> None:
        self.lines = text.split("\n")
        self.first = first  # number of the first line
        # Line checks allowed in total: entries of one file are each looked up, so unbounded
        # searches would be quadratic. Past the budget, lines are left unknown.
        self.budget = 20 * len(text) + 10_000  # characters checked, so long lines count fully

    def find(self, pattern: str, after: int | None = None) -> int | None:
        regex = re.compile(pattern)
        start = max((after or self.first) - self.first, 0)
        for index in range(start, len(self.lines)):
            if self.budget <= 0:
                return None
            self.budget -= len(self.lines[index]) + 1
            if regex.search(self.lines[index]):
                return index + self.first
        return None


def _yaml_documents(text: str, *, skip_bad: bool = False) -> list[tuple[yaml.Node, Any]]:
    """Parsed YAML documents with their nodes.

    YAML aliases let a small file describe a huge value (a "billion laughs" file). Every reader
    walks the parsed values, so the expanded size is checked once here, on the node graph,
    before anything is built: past twice the file size (plus a margin) the file is rejected.
    With ``skip_bad``, a document that cannot be built is skipped instead of failing the file.
    """
    nodes = [n for n in yaml.compose_all(text) if n is not None]
    budget = 2 * len(text) + 10_000
    sizes: dict[int, int] = {}
    total = 0
    for node in nodes:
        total += expanded_size(node, sizes, budget)
        if total > budget:  # counted over the whole file, not per document
            raise _Invalid("YAML aliases expand too far")
    loader = yaml.SafeLoader("")
    documents: list[tuple[yaml.Node, Any]] = []
    for node in nodes:
        try:
            documents.append((node, loader.construct_document(node)))
        except (yaml.YAMLError, ValueError, TypeError, RecursionError):
            if not skip_bad:
                raise
            loader = yaml.SafeLoader("")  # a failed build leaves state behind
    return documents


def _where(rel: str, line: int | None) -> Location:
    return Location(path=rel, start_line=line, end_line=line)


def _string(value: object) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _label(value: str | None) -> str | None:
    """A name or "what runs" for the report, cut to a bounded length."""
    if value is None:
        return None
    return value if len(value) <= MAX_LABEL else value[: MAX_LABEL - 1] + "\u2026"


def _zone(value: object) -> str | None:
    """A declared time zone: an IANA-style name, or a marker (the text is not echoed)."""
    text = _string(value)
    if text is None:
        return None
    return text if _ZONE.fullmatch(text) else "[unreadable]"


def _directory(rel: str) -> str:
    parent = str(PurePosixPath(rel).parent)
    return "" if parent == "." else parent


# --- GitHub Actions --------------------------------------------------------------------------


def _github(ctx: _Context, rel: str, text: str, budget: int) -> list[Job]:
    data = _load(text, "yaml")
    if not isinstance(data, dict):
        return []
    on = data.get("on", data.get(True))  # YAML 1.1 reads a bare `on` key as true
    entries = [e for e in _list(_mapping(on).get("schedule")) if isinstance(e, dict)]
    entries = [e for e in entries if _string(e.get("cron"))]
    if not entries:
        return []
    # An entry without a time zone runs in UTC; keep that apart from entries that declare one.
    declared = [_zone(e.get("timezone")) for e in entries]
    zones = sorted({z or "UTC" for z in declared}) if any(declared) else []
    jobs = _mapping(data.get("jobs"))
    files: list[Text] = []
    uses: list[str] = []
    workflow_dir = _working_directory(data, "")
    seen_runs: set[tuple[int, str]] = set()  # an aliased script is scanned once per directory
    for job in jobs.values():
        job = _mapping(job)
        if isinstance(job.get("uses"), str):
            uses.append(job["uses"])
        job_dir = _working_directory(job, workflow_dir)
        for step in _list(job.get("steps")):
            step = _mapping(step)
            if isinstance(step.get("run"), str):
                # Scripts resolve against the step's working directory, as the runner does.
                step_dir = _string(step.get("working-directory"))
                base = _safe_directory(step_dir) if step_dir is not None else job_dir
                if (id(step["run"]), base) not in seen_runs:
                    seen_runs.add((id(step["run"]), base))
                    files += [f for f in _scripts(ctx, [step["run"]], base) if f not in files]
            if isinstance(step.get("uses"), str):
                uses.append(step["uses"])
    files += _local_actions(ctx, list(dict.fromkeys(uses)))
    # Two workflows do the same work only when everything that shapes it is identical: jobs with
    # their step order, matrices, inputs, env and directories, plus workflow env and defaults.
    work = {"env": data.get("env"), "defaults": data.get("defaults"), "jobs": jobs}
    return [
        Job(
            source="github-actions",
            dialect=_cron.GITHUB,
            name=_label(_string(data.get("name")) or PurePosixPath(rel).stem) or "",
            location=_where(rel, _Lines(text).find(r"^[ \t]*(?:-[ \t]*)?cron[ \t]*:")),
            schedules=[str(e["cron"]).strip() for e in entries],
            timezone=_label(", ".join(zones)) or None,
            zones=[z or "UTC" for z in declared],
            runs=_label(f"jobs: {', '.join(str(j) for j in jobs)}") if jobs else None,
            key="gha:" + _canonical(work) if jobs else None,
            texts=[text, *_contents(ctx, files)],
        )
    ]


def _canonical(value: object) -> str:
    """A stable text form of a parsed YAML value for comparison (internal only). Each shared
    object (a YAML alias) is written once and referenced afterwards, so the size stays that of
    the file however the aliases nest."""
    seen: dict[int, int] = {}

    def walk(item: object) -> object:
        if isinstance(item, str) and len(item) > 64:
            pass  # long strings are tracked like containers: an alias repeats the same object
        elif _scalar(item):
            return item
        if id(item) in seen:
            return f"<ref {seen[id(item)]}>"
        seen[id(item)] = len(seen)
        if isinstance(item, dict):
            return {str(k): walk(v) for k, v in item.items()}
        if isinstance(item, list | tuple):  # tuples: YAML !!pairs and !!omap
            return [walk(v) for v in item]
        if isinstance(item, date | datetime | bytes):
            return repr(item)
        return f"<{type(item).__name__}>"  # never str() an unknown object: it may be a container

    return json.dumps(walk(value), sort_keys=True)


def _scalar(value: object) -> bool:
    return value is None or isinstance(value, str | int | float | bool)


def _working_directory(scope: dict[str, Any], inherited: str) -> str:
    """``defaults.run.working-directory`` of a workflow or job, or the inherited one."""
    value = _string(_mapping(_mapping(scope.get("defaults")).get("run")).get("working-directory"))
    return _safe_directory(value) if value is not None else inherited


def _safe_directory(value: str) -> str:
    """A literal directory relative to the repository root; expressions are not resolved."""
    if "${{" in value:
        return ""
    return value.removeprefix("./").strip("/")


def _local_actions(ctx: _Context, uses: list[str]) -> list[Text]:
    found: list[Text] = []
    for ref in uses:
        if not ref.startswith("./"):
            continue
        local = ref[2:].split("@", 1)[0].strip("/")
        if local.endswith((".yml", ".yaml")):  # a reusable workflow
            workflow = _file(ctx, local)
            if workflow is not None:
                found.append(workflow)
                found.extend(_scripts(ctx, [workflow[1]], ""))
            continue
        directory = local
        for name in ("action.yml", "action.yaml"):
            action = _file(ctx, f"{directory}/{name}")
            if action is not None:
                found.append(action)
                found.extend(_scripts(ctx, [action[1]], directory))
    return found


# --- Vercel ----------------------------------------------------------------------------------


def _vercel(ctx: _Context, rel: str, text: str, budget: int) -> list[Job]:
    data = _load(text, "json")
    if not isinstance(data, dict):
        raise _Invalid("the top level is not an object")
    root = _directory(rel)
    lines = _Lines(text)
    found: list[Job] = []
    for index, cron in enumerate(_list(data.get("crons"))):
        if len(found) >= budget:
            return found
        cron = _mapping(cron)
        schedule = _string(cron.get("schedule"))
        if not schedule:
            continue
        path = _string(cron.get("path")) or ""
        route = _route(path)
        found.append(
            Job(
                source="vercel",
                dialect=_cron.VERCEL,
                name=_label(route) or f"crons[{index}]",
                location=_where(rel, lines.find(rf"\"path\"\s*:\s*\"{re.escape(path)}\"")),
                schedules=[schedule],
                runs=_label(route) or None,
                # The query can select the work; the root keeps monorepo projects apart. Legacy
                # crons are called with GET.
                key=f"vercel:{root}:GET:{path}" if path else None,
                texts=_contents(ctx, _route_files(ctx, root, route)),
            )
        )
    for name, entry in _mapping(data.get("schedules")).items():
        if len(found) >= budget:
            return found
        entry = _mapping(entry)
        schedule = _string(entry.get("schedule"))
        if not schedule:
            continue
        path = _string(entry.get("path")) or ""
        route = _route(path)
        function = _string(entry.get("function"))
        topic = _string(entry.get("topic"))
        files = _route_files(ctx, root, route)
        if function:
            files += _function_files(ctx, _join(root, function))
        runs = route or function or (f"topic {topic}" if topic else None)
        method = (_string(entry.get("requestMethod")) or "POST").upper()
        found.append(
            Job(
                source="vercel",
                dialect=_cron.VERCEL,
                name=_label(str(name)) or "",
                location=_where(rel, lines.find(rf"\"{re.escape(str(name))}\"\s*:")),
                schedules=[schedule],
                timezone=_zone(entry.get("timezone")),
                runs=_label(runs),
                key=f"vercel:{root}:{method}:{path or runs}" if runs else None,  # keeps the query
                texts=_contents(ctx, files),
            )
        )
    return found


def _route(path: str) -> str:
    """The route of a Vercel path without its query; empty for anything but a local path (a URL
    would carry a host and user info into the report)."""
    if not path.startswith("/") or path.startswith("//"):
        return ""
    return path.split("?", 1)[0].split("#", 1)[0]


def _scope_text(scope: dict[str, Any], env: str | None) -> str:
    """One Worker deployment's settings as text, without other environments."""
    own = {k: v for k, v in scope.items() if env is not None or k != "env"}
    return json.dumps(own, default=str)


def _function_files(ctx: _Context, rel: str) -> list[Text]:
    """A Vercel function given by path, with or without its extension."""
    for suffix in ("", ".ts", ".js", ".mjs", ".py", ".go", "/index.ts", "/index.js"):
        found = _file(ctx, f"{rel}{suffix}")
        if found is not None:
            return [found]
    return []


def _route_files(ctx: _Context, root: str, route: str) -> list[Text]:
    """Source of a Vercel route: App Router, Pages Router or ``api/`` functions."""
    tail = route.strip("/")
    if not route.startswith("/") or not tail:
        return []
    candidates: list[str] = []
    for src in ("", "src/"):
        for ext in ("ts", "js", "tsx", "jsx", "mjs"):
            candidates += [
                f"{src}app/{tail}/route.{ext}",
                f"{src}pages/{tail}.{ext}",
                f"{src}pages/{tail}/index.{ext}",
            ]
    for ext in ("ts", "js", "mjs", "py", "go"):
        candidates += [f"{tail}.{ext}", f"{tail}/index.{ext}"]
    return [f for c in candidates if (f := _file(ctx, _join(root, c))) is not None]


# --- Cloudflare Workers ----------------------------------------------------------------------


def _cloudflare(ctx: _Context, rel: str, text: str, budget: int) -> list[Job]:
    data = _load(text, rel.rsplit(".", 1)[1])
    if not isinstance(data, dict):
        raise _Invalid("the top level is not a mapping")
    base = _directory(rel)
    worker = _string(data.get("name")) or base or "worker"
    scopes: list[tuple[str, str | None, dict[str, Any]]] = [(worker, None, data)]
    scopes += [
        (f"{worker} ({env})", str(env), cfg)
        for env, cfg in _mapping(data.get("env")).items()
        if isinstance(cfg, dict)
    ]
    lines = _Lines(text)
    found: list[Job] = []
    for name, env, scope in scopes:
        if len(found) >= budget:
            break
        # `triggers` and `main` are inheritable: an environment without its own runs the top-level
        # crons as a separate deployment.
        triggers = scope.get("triggers") if "triggers" in scope else data.get("triggers")
        crons = _mapping(triggers).get("crons")
        schedules = (
            [c.strip() for c in crons if isinstance(c, str) and c.strip()]
            if isinstance(crons, list)
            else []
        )
        if not schedules:
            continue
        main = _string(scope.get("main")) or _string(data.get("main"))
        files = [f for f in [_file(ctx, _join(base, main))] if f is not None] if main else []
        # The environment's own section (`[env.x.triggers]` or `"x": {`), then its first cron.
        start = lines.find(rf"(?:\benv\.|\"){re.escape(env)}(?![\w-])") if env else None
        found.append(
            Job(
                source="cloudflare-workers",
                name=_label(name) or "",
                location=_where(rel, lines.find(re.escape(schedules[0]), after=start)),
                schedules=schedules,
                dialect=_cron.CLOUDFLARE,
                runs=_label(main),
                key=f"cloudflare:{rel}#{name}",  # environments are separate deployments
                # vars are per environment (not inherited), so only this scope's settings count
                texts=[_scope_text(scope, env), *_contents(ctx, files)],
            )
        )
    return found


# --- Kubernetes ------------------------------------------------------------------------------


def _kubernetes(ctx: _Context, rel: str, text: str, budget: int) -> list[Job]:
    if not _CRONJOB.search(text):
        return []
    try:
        # Each document is built from its own parsed node, and its position comes from the
        # parser's marks: no re-parsing of slices and no line search across documents.
        documents = _yaml_documents(text, skip_bad=True)
    except (yaml.YAMLError, RecursionError, ValueError):
        return []  # templated manifests (Helm charts) are not plain YAML
    found: list[Job] = []
    for node, doc in documents:
        if len(found) >= budget:
            break
        doc = _mapping(doc)
        if doc.get("kind") != "CronJob" or not (_string(doc.get("apiVersion")) or "").startswith(
            "batch/"
        ):
            continue
        spec = _mapping(doc.get("spec"))
        schedule = _string(spec.get("schedule"))
        if not schedule:
            continue
        name = _string(_mapping(doc.get("metadata")).get("name")) or "cronjob"
        namespace = _string(_mapping(doc.get("metadata")).get("namespace"))
        pod = _mapping(
            _mapping(_mapping(_mapping(spec.get("jobTemplate")).get("spec")).get("template")).get(
                "spec"
            )
        )
        containers = [c for c in _list(pod.get("containers")) if isinstance(c, dict)]
        images = [i for c in containers if (i := _string(c.get("image")))]
        commands = [
            # Strings only, and bounded: an alias can repeat one long string many times.
            " ".join(
                a for a in [*_list(c.get("command")), *_list(c.get("args"))] if isinstance(a, str)
            )[:MAX_COMMAND]
            for c in containers
        ]
        commands = [c for c in commands if c]
        files = _scripts(ctx, commands, "")
        # The document's own text (from the start of its first line), for the model search.
        source = text[node.start_mark.index - node.start_mark.column : node.end_mark.index]
        lines = _Lines(source, first=node.start_mark.line + 1)
        found.append(
            Job(
                source="kubernetes",
                dialect=_cron.KUBERNETES,
                name=_label(name) or "",
                location=_where(
                    rel,
                    lines.find(rf"^[ \t]*name[ \t]*:[ \t]*[\"']?{re.escape(name)}\b")
                    or node.start_mark.line + 1,
                ),
                schedules=[schedule],
                timezone=_zone(spec.get("timeZone")),
                suspended=spec.get("suspend") is True,
                runs=_label(", ".join(_image_name(i) for i in images)) or None,
                # The whole job template (containers, volumes, service account, ...) decides the
                # work, in canonical form, internal only. The namespace decides which ConfigMaps
                # and Secrets the names refer to; without one, the manifest's directory stands in
                # (copies per environment or cluster). Tags keep the two apart.
                key="k8s:"
                + _canonical(
                    [
                        ["namespace", namespace] if namespace else ["directory", _directory(rel)],
                        spec.get("jobTemplate"),
                    ]
                )
                if containers
                else None,
                texts=[source, *_contents(ctx, files)],
            )
        )
    return found


def _image_name(image: str) -> str:
    """An image reference without its registry host (hosts and account ids stay out)."""
    first, _, rest = image.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        return rest
    return image


def _list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


# --- crontab ---------------------------------------------------------------------------------


def _crontab(ctx: _Context, rel: str, text: str, budget: int) -> list[Job]:
    # System crontabs (/etc/crontab, /etc/cron.d/*) have a user field before the command.
    system = (
        PurePosixPath(rel).parent.name == "cron.d"
        or rel == "etc/crontab"
        or rel.endswith("/etc/crontab")
    )
    zone: str | None = None
    env: dict[str, str] = {}  # assignments in effect; they can select the work or the model
    version = 0  # bumped by every assignment: cached results below hold for one version
    shared: dict[tuple[int, int, frozenset[str]], tuple[str, str]] = {}
    script_names: dict[tuple[int, int], frozenset[str]] = {}
    found: list[Job] = []
    for number, raw in enumerate(text.split("\n"), 1):
        if len(found) >= budget:
            break
        line = raw.strip()
        if line.startswith("-"):  # cronie: "-" before the schedule only turns off syslog
            line = line[1:].lstrip()
        if not line or line.startswith("#"):
            continue
        if line[0] not in "0123456789*@":  # schedules start with a digit, * or @
            if _ASSIGNMENT.match(line):  # NAME=value (spaces allowed around =)
                name, value = line.split("=", 1)
                value = value.strip().strip("\"'")
                if name.strip() not in _CRON_DAEMON_VARIABLES:
                    env[name.strip()] = value
                    version += 1
                if name.strip() == "CRON_TZ":  # TZ only sets the job's environment
                    zone = _zone(value)
            continue  # anything else is not a job line
        words = line.split()
        fields = 1 if words[0].startswith("@") else 5
        schedule = " ".join(words[:fields])
        user = words[fields] if system and len(words) > fields else ""
        # The rest of the line as written: whitespace inside quoted arguments is significant.
        lead = re.match(rf"\s*(?:\S+\s+){{{fields + (1 if system else 0)}}}", line)
        entry = line[lead.end() :] if lead else ""
        # An unescaped % ends the command and starts the job's standard input (internal only).
        command = re.split(r"(?<!\\)%", entry, maxsplit=1)[0].replace("\\%", "%")
        scripts = _contents(ctx, _scripts(ctx, [command], ""))
        # Only assignments the command or its scripts use: a key or model set for other lines
        # must not mark every job (internal only).
        # Variables named by the scripts are worked out once per script set and variable
        # version; the command's own are few. One text per result is shared by the jobs that use
        # it, and the key holds its digest, so a long value is not copied into every job.
        if (version, id(scripts)) not in script_names:
            names = frozenset().union(*(_words(ctx, t) for t in scripts))
            script_names[(version, id(scripts))] = frozenset(names & env.keys())
        from_command = frozenset(_words(ctx, command) & env.keys())
        identity = (version, id(scripts), from_command)
        if identity not in shared:
            used = sorted(script_names[(version, id(scripts))] | from_command)
            text_ = "\n".join(f"{k}={env[k]}" for k in used)
            shared[identity] = (text_, hashlib.sha256(text_.encode()).hexdigest())
        assignments, digest = shared[identity]
        found.append(
            Job(
                source="crontab",
                name=f"line {number}",
                location=_where(rel, number),
                schedules=[schedule],
                timezone=zone,
                runs=_label(_program(command)),
                # The file's directory keeps copies for other hosts or environments apart.
                key=f"cmd:{_directory(rel)}\n{user}\n{digest}\n{entry}"
                if command.strip()
                else None,
                texts=[assignments, command, *scripts],
            )
        )
    return found


_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _words(ctx: _Context, text: str) -> frozenset[str]:
    """Identifiers in a text (``$NAME``, ``${NAME}``, ``os.environ["NAME"]`` all name NAME),
    collected once per text in a run."""
    if id(text) not in ctx.words:
        ctx.words[id(text)] = frozenset(_IDENTIFIER.findall(text))
    return ctx.words[id(text)]


def _program(command: str) -> str | None:
    """The program and the script it runs, without other arguments (they may hold secrets)."""
    try:
        words = shlex.split(command)
    except ValueError:  # unbalanced quotes: do not guess where a value ends
        return None
    words = [w for w in words if not _ASSIGNMENT.match(w)]
    if not words:
        return None
    program = PurePosixPath(words[0]).name
    script = next((w for w in words[1:3] if _SCRIPT.fullmatch(w)), None)
    return f"{program} {script}" if script else program


# --- files a job calls -----------------------------------------------------------------------


def _join(base: str, rel: str) -> str:
    return f"{base}/{rel}" if base else rel


def _file(ctx: _Context, rel: str) -> Text | None:
    """A file inside the target, or None (outside, missing, a link, too large or not text).
    Each file is read once per run and shared by every job that calls it."""
    target = ctx.target
    inside = relative_path(target, str(target / rel))
    if inside is None:
        return None
    if inside not in ctx.texts:
        ctx.texts[inside] = _read_inside(target, inside)
    text = ctx.texts[inside]
    return (inside, text) if text is not None else None


def _read_inside(target: Path, inside: str) -> str | None:
    path = target / inside
    try:
        if path.is_symlink() or not path.is_file():
            return None
        if not path.resolve().is_relative_to(target.resolve()):
            return None
        return _read_text(path)
    except (OSError, _Invalid):
        return None


def _scripts(ctx: _Context, commands: Iterable[str], base: str) -> list[Text]:
    """Local scripts named in commands. Absolute paths (in a container or on a server) are tried
    against the target by their trailing components."""
    found: list[Text] = []
    for command in commands:
        for number, match in enumerate(_SCRIPT.finditer(command)):
            if number >= MAX_SCRIPTS:
                break
            path = match[1]
            if path.startswith("/"):
                # Longest suffix first, at most a few components, built one at a time.
                parts = path.strip("/").split("/")[-MAX_SCRIPT_COMPONENTS:]
                options: Iterator[str] = ("/".join(parts[i:]) for i in range(len(parts)))
            else:
                options = iter([_join(base, path)])
            file = next((f for o in options if (f := _file(ctx, o)) is not None), None)
            if file is not None and file not in found:
                found.append(file)
    return found


def _contents(ctx: _Context, files: list[Text]) -> list[str]:
    """The files' text plus files they import by relative path, one level deep. Results are
    shared within a run: many jobs often call the same scripts."""
    key = tuple(rel for rel, _ in files)
    if key not in ctx.contents:
        ctx.contents[key] = _read_imports(ctx, files)
    return ctx.contents[key]


def _read_imports(ctx: _Context, files: list[Text]) -> list[str]:
    texts = [text for _, text in files]
    seen = {rel for rel, _ in files}

    def add(imported: Text | None) -> bool:
        if imported is None:
            return False
        if imported[0] not in seen:  # each file once, however often it is imported
            seen.add(imported[0])
            texts.append(imported[1])
        return True

    for rel, _ in files:
        for imported in _imports_of(ctx, rel):
            add(imported)
    return texts


def _imports_of(ctx: _Context, rel: str) -> list[Text]:
    """Files one file imports by relative path, worked out once per file in a run."""
    if rel in ctx.imports:
        return ctx.imports[rel]
    text = ctx.texts.get(rel) or ""
    here = PurePosixPath(rel).parent
    found: list[Text] = []
    for match in itertools.islice(_JS_IMPORT.finditer(text), MAX_IMPORTS):
        for suffix in _IMPORT_SUFFIXES:
            imported = _file(ctx, str(here / f"{match[1]}{suffix}"))
            if imported is not None:
                found.append(imported)
                break
    for match in itertools.islice(_PY_IMPORT.finditer(text), MAX_IMPORTS):
        dots, module = match[1], match[2]
        if module:
            path = here.joinpath(*([".."] * (len(dots) - 1)), *module.split("."))
            imported = _file(ctx, f"{path}.py")
            if imported is not None:
                found.append(imported)
    ctx.imports[rel] = found
    return found
