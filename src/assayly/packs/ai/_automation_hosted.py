"""Scheduled jobs of hosted platforms: Render, Netlify and Supabase Cron (pg_cron).

Formats checked against vendor documentation on 2026-12-25:

- Render: ``render.yaml``, services with ``type: cron`` and a ``schedule`` in the root
  ``services`` list, in ``ungrouped.services`` and in ``projects[].environments[].services``;
  ``startCommand`` is what runs, ``rootDir`` where; UTC;
- Netlify scheduled functions: ``[functions."<name>"] schedule = "..."`` in ``netlify.toml``, or
  ``export const config = { schedule: "..." }`` in a JavaScript or TypeScript function. Functions
  are ``<name>.<ext>``, ``<name>/<name>.<ext>`` or ``<name>/index.<ext>`` in the functions
  directory (``netlify/functions``, or ``[functions] directory``); UTC;
- Supabase Cron: ``cron.schedule``, ``cron.schedule_in_database``, ``cron.alter_job`` and
  ``cron.unschedule`` calls in ``supabase/migrations/*.sql``, replayed in file order: a name
  scheduled again replaces the job, an unscheduled one is gone. A command that posts to
  ``/functions/v1/<name>`` runs the Edge Function ``supabase/functions/<name>/index.ts``.

Nothing is executed. As for the other schedulers, commands and file text stay in memory.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from assayly.models import Location
from assayly.packs.ai import _cron
from assayly.packs.ai._automation_sources import (
    MAX_COMMAND,
    Job,
    Text,
    _canonical,
    _contents,
    _Context,
    _directory,
    _file,
    _Invalid,
    _join,
    _label,
    _Lines,
    _list,
    _load,
    _mapping,
    _program,
    _safe_directory,
    _scripts,
    _string,
    _where,
)
from assayly.packs.app._sql_replay import blank_non_code

# --- Render ----------------------------------------------------------------------------------


def render(ctx: _Context, rel: str, text: str, budget: int) -> list[Job]:
    data = _load(text, "yaml")
    if not isinstance(data, dict):
        raise _Invalid("the top level is not a mapping")
    services = [
        *_list(data.get("services")),
        *_list(_mapping(data.get("ungrouped")).get("services")),
    ]
    for project in _list(data.get("projects")):
        for environment in _list(_mapping(project).get("environments")):
            services += _list(_mapping(environment).get("services"))
    base = _directory(rel)
    lines = _Lines(text)
    found: list[Job] = []
    for index, service in enumerate(services):
        if len(found) >= budget:
            break
        service = _mapping(service)
        schedule = _string(service.get("schedule"))
        if service.get("type") != "cron" or not schedule:
            continue
        name = _string(service.get("name")) or f"cron[{index}]"
        root = _join(base, _safe_directory(_string(service.get("rootDir")) or ""))
        command = (_string(service.get("startCommand")) or "")[:MAX_COMMAND]
        found.append(
            Job(
                source="render",
                dialect=_cron.RENDER,
                name=_label(name) or "",
                location=_where(
                    rel, lines.find(rf"^[ \t]*(?:-[ \t]*)?name[ \t]*:[ \t]*[\"']?{re.escape(name)}")
                ),
                schedules=[schedule],
                runs=_label(_program(command)) if command else None,
                # The directory keeps the same command of two services or blueprints apart.
                key=f"render:{root}\n{command}" if command else None,
                # The service's own settings (its environment variables may name the model).
                texts=[_canonical(service), *_contents(ctx, _scripts(ctx, [command], root))],
            )
        )
    return found


# --- Netlify ---------------------------------------------------------------------------------

NETLIFY_SUFFIXES = (".mts", ".mjs", ".ts", ".js", ".cts", ".cjs")
_NETLIFY_DEFAULT = "netlify/functions"
_NETLIFY_CONFIG = re.compile(r"\bexport\s+const\s+config\b")
# A literal only: a schedule built in code is not read.
_NETLIFY_SCHEDULE = re.compile(r"""\bschedule\s*:\s*(["'`])([^"'`\n\\$]{1,256})\1""")


@dataclass
class NetlifySite:
    """What one ``netlify.toml`` says about functions; None in the run's table for a file that
    could not be read (its functions are then left alone: the file is reported instead)."""

    directory: str  # target-relative functions directory
    scheduled: set[str] = field(default_factory=set)  # functions the file gives a schedule


def netlify(ctx: _Context, rel: str, text: str, budget: int) -> list[Job]:
    base = _directory(rel)
    ctx.netlify[base] = None
    data = _load(text, "toml")
    functions = _mapping(data.get("functions"))
    declared = _string(functions.get("directory"))
    directory = _join(base, _safe_directory(declared) if declared else _NETLIFY_DEFAULT)
    site = NetlifySite(directory)
    ctx.netlify[base] = site
    lines = _Lines(text)
    found: list[Job] = []
    for name, settings in functions.items():
        if len(found) >= budget:
            break
        schedule = _string(_mapping(settings).get("schedule"))
        if not schedule:
            continue
        site.scheduled.add(str(name))
        header = lines.find(rf"^[ \t]*\[[ \t]*functions[ \t]*\.[ \t]*[\"']?{re.escape(str(name))}")
        entry = _function_file(ctx, directory, str(name))
        found.append(
            _netlify_job(
                ctx,
                base,
                str(name),
                schedule,
                _where(rel, lines.find(r"^[ \t]*schedule[ \t]*=", after=header) or header),
                entry,
            )
        )
    return found


def netlify_inline(ctx: _Context, scripts: list[str]) -> list[tuple[str, Job]]:
    """Schedules set in the functions themselves, as (file, job). A function that
    ``netlify.toml`` already schedules is one job, not two."""
    custom = {
        site.directory: (base, site)
        for base, site in ctx.netlify.items()
        if site is not None and site.directory != _join(base, _NETLIFY_DEFAULT)
    }
    found: list[tuple[str, Job]] = []
    seen: set[tuple[str, str]] = set()
    for rel in scripts:
        placed = _netlify_function(ctx, custom, rel)
        if placed is None or placed in seen:
            continue
        base, name = placed
        seen.add(placed)
        site = ctx.netlify.get(base)
        if site is not None and name in site.scheduled:
            continue
        entry = _file(ctx, rel)
        if entry is None:
            continue
        config = _NETLIFY_CONFIG.search(entry[1])
        match = _NETLIFY_SCHEDULE.search(entry[1], config.end()) if config else None
        if match is None:
            continue
        line = entry[1].count("\n", 0, match.start()) + 1
        found.append((rel, _netlify_job(ctx, base, name, match[2], _where(rel, line), entry)))
    return found


def _netlify_function(
    ctx: _Context, custom: dict[str, tuple[str, NetlifySite]], rel: str
) -> tuple[str, str] | None:
    """(site directory, function name) of a file that is a function's entry file."""
    path = PurePosixPath(rel)
    if path.suffix not in NETLIFY_SUFFIXES:
        return None
    for parent in (path.parent, path.parent.parent):  # <name>.<ext>, or one directory deeper
        directory = "" if str(parent) == "." else str(parent)
        if directory in custom:
            base = custom[directory][0]
        elif directory == _NETLIFY_DEFAULT or directory.endswith("/" + _NETLIFY_DEFAULT):
            base = directory[: -len(_NETLIFY_DEFAULT)].rstrip("/")
            if base in ctx.netlify:  # unreadable, or its functions live elsewhere
                site = ctx.netlify[base]
                if site is None or site.directory != directory:
                    return None
        else:
            continue
        if parent == path.parent:
            return base, path.stem
        folder = path.parent.name
        return (base, folder) if path.stem in {folder, "index"} else None
    return None


def _function_file(ctx: _Context, directory: str, name: str) -> Text | None:
    for layout in (f"{name}", f"{name}/{name}", f"{name}/index"):
        for suffix in NETLIFY_SUFFIXES:
            found = _file(ctx, f"{directory}/{layout}{suffix}")
            if found is not None:
                return found
    return None


def _netlify_job(
    ctx: _Context, base: str, name: str, schedule: str, location: Location, entry: Text | None
) -> Job:
    return Job(
        source="netlify",
        dialect=_cron.NETLIFY,
        name=_label(name) or "",
        location=location,
        schedules=[schedule],
        runs=_label(f"function {name}"),
        key=f"netlify:{base}:{name}",
        texts=_contents(ctx, [entry]) if entry else [],
    )


# --- Supabase Cron (pg_cron) -----------------------------------------------------------------

_PG_CALL = re.compile(
    r"\bcron\s*\.\s*(schedule_in_database|schedule|unschedule|alter_job)\s*\(", re.IGNORECASE
)
_PG_NAMED = re.compile(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=>)")
_PG_DOLLAR = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
_PG_JOB_NAME = re.compile(r"\bjobname\s*=\s*'((?:[^']|'')*)'", re.IGNORECASE)
_PG_EDGE = re.compile(r"/functions/v1/([A-Za-z0-9_-]{1,64})")
_PG_ROUTINE = re.compile(r"\s*(select|call|perform)\s+([A-Za-z_][\w.]{0,80})\s*\(", re.IGNORECASE)
_PG_VERB = re.compile(r"\s*([A-Za-z]{2,20})\b")
_PG_PARAMETERS = {
    "schedule": ("job_name", "schedule", "command"),
    "schedule_in_database": ("job_name", "schedule", "command", "database", "username", "active"),
    "alter_job": ("job_id", "schedule", "command", "database", "username", "active"),
    "unschedule": ("job_name",),
}
NOT_LITERAL = "[not a literal]"  # stands for a schedule written as an expression


def is_migration(rel: str) -> bool:
    path = PurePosixPath(rel)
    return (
        path.suffix == ".sql"
        and path.parent.name == "migrations"
        and path.parent.parent.name == "supabase"
    )


def pg_cron(ctx: _Context, migrations: list[str], inputs: list[str]) -> list[tuple[str, Job]]:
    """Jobs left after replaying each project's migrations in file-name order, as (file, job).
    A migration with a cron call is added to ``inputs``, whatever became of its jobs."""
    found: list[tuple[str, Job]] = []
    by_project: dict[str, list[str]] = {}
    for rel in migrations:
        by_project.setdefault(str(PurePosixPath(rel).parent.parent), []).append(rel)
    for project, files in by_project.items():
        jobs: dict[str, tuple[str, Job]] = {}
        for rel in sorted(files):
            file = _file(ctx, rel)
            if file is not None and "cron" in file[1] and _pg_replay(ctx, project, file, jobs):
                inputs.append(rel)
        found.extend(jobs.values())
    return found


def _pg_replay(ctx: _Context, project: str, file: Text, jobs: dict[str, tuple[str, Job]]) -> bool:
    """Apply one migration's cron calls to ``jobs``; whether it had any."""
    rel, sql = file
    calls = 0
    code = blank_non_code(sql)
    position, line, counted = 0, 1, 0
    while (call := _PG_CALL.search(code, position)) is not None:
        arguments, position = _pg_arguments(code, sql, call.end())
        if arguments is None:
            continue
        calls += 1
        line += code.count("\n", counted, call.start())
        counted = call.start()
        function = call[1].lower()
        given = _pg_bind(code, sql, arguments, _PG_PARAMETERS[function])
        if (
            function == "schedule"
            and len(arguments) == 2
            and set(given) == {"job_name", "schedule"}
        ):
            # The two-argument form: (schedule, command), a job without a name.
            given = {"schedule": given["job_name"], "command": given["schedule"]}
        name = _pg_literal(*given["job_name"]) if "job_name" in given else None
        if function == "unschedule":
            jobs.pop(name or "", None)  # by number: not known here, the job stays listed
        elif function == "alter_job":
            wanted = _PG_JOB_NAME.search(given["job_id"][1]) if "job_id" in given else None
            current = jobs.get(wanted[1].replace("''", "'")) if wanted else None
            if current is not None:
                _pg_alter(ctx, project, current[1], given)
        elif given.get("schedule", ("", ""))[1].strip():  # a call with a schedule argument
            key = name or f"{rel}:{line}"
            job = Job(
                source="supabase-cron",
                dialect=_cron.PG_CRON,
                name=_label(name) or f"line {line}",
                location=_where(rel, line),
                schedules=[_pg_literal(*given["schedule"]) or NOT_LITERAL],
            )
            _pg_command(ctx, project, job, given.get("command"))
            job.suspended = _pg_code(given.get("active")) == "false"
            jobs[key] = (rel, job)  # a name scheduled again: the new job replaces the old one
    return calls > 0


def _pg_arguments(code: str, sql: str, start: int) -> tuple[list[tuple[int, int]] | None, int]:
    """Spans of a call's arguments and where the call ends. Comments, strings and dollar-quoted
    bodies are blank in ``code``, so every bracket and comma here is code. A call that does not
    close before its statement ends is not read."""
    spans: list[tuple[int, int]] = []
    depth, begin, index = 1, start, start
    while index < len(code):
        char = code[index]
        if char == '"':  # a quoted name may hold brackets
            close = code.find('"', index + 1)
            index = len(code) if close == -1 else close
        elif char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
            if depth == 0:
                if sql[begin:index].strip() or spans:  # not a call without arguments
                    spans.append((begin, index))
                return spans, index + 1
        elif char == "," and depth == 1:
            spans.append((begin, index))
            begin = index + 1
        elif char == ";":
            break
        index += 1
    return None, index


def _pg_bind(
    code: str, sql: str, spans: list[tuple[int, int]], parameters: tuple[str, ...]
) -> dict[str, tuple[str, str]]:
    """Arguments by parameter name, each as (code, text as written)."""
    given: dict[str, tuple[str, str]] = {}
    for position, (begin, end) in enumerate(spans):
        named = _PG_NAMED.match(code, begin, end)
        if named:
            given[named[1].lower()] = (code[named.end() : end], sql[named.end() : end])
        elif position < len(parameters):
            given[parameters[position]] = (code[begin:end], sql[begin:end])
    return given


def _pg_code(argument: tuple[str, str] | None) -> str:
    return argument[0].strip().lower() if argument else ""


def _pg_literal(code: str, written: str) -> str | None:
    """The value of an argument that is one string literal; None for anything else."""
    if code.strip() not in {"", "e", "E"}:  # a literal is blank in the code, but for an E prefix
        return None
    text = written.strip()
    if text[:1] in {"e", "E"}:
        text = text[1:]
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return text[1:-1].replace("''", "'")
    tag = _PG_DOLLAR.match(text)
    if tag and text.endswith(tag[0]) and len(text) >= 2 * len(tag[0]):
        return text[len(tag[0]) : -len(tag[0])]
    return None


def _pg_alter(ctx: _Context, project: str, job: Job, given: dict[str, tuple[str, str]]) -> None:
    if "schedule" in given and _pg_code(given["schedule"]) != "null":
        job.schedules = [_pg_literal(*given["schedule"]) or NOT_LITERAL]
    if "command" in given and _pg_code(given["command"]) != "null":
        _pg_command(ctx, project, job, given["command"])
    if _pg_code(given.get("active")) in {"true", "false"}:
        job.suspended = _pg_code(given.get("active")) == "false"


def _pg_command(ctx: _Context, project: str, job: Job, argument: tuple[str, str] | None) -> None:
    """What the job runs. The command may hold keys and URLs: only the kind of statement, a
    routine's name or an Edge Function's name is shown."""
    command = (_pg_literal(*argument) if argument else None) or ""
    edge = _PG_EDGE.search(command)
    routine = _PG_ROUTINE.match(command)
    verb = _PG_VERB.match(command)
    files: list[Text] = []
    if edge:
        runs: str | None = f"edge function {edge[1]}"
        entry = _file(ctx, f"{project}/functions/{edge[1]}/index.ts")
        files = [entry] if entry else []
    elif routine:
        runs = f"{routine[1].lower()} {routine[2]}"
    else:
        runs = verb[1].upper() if verb else None
    job.runs = _label(runs)
    job.key = f"pg_cron:{project}\n{' '.join(command.split())}" if command.strip() else None
    job.texts = [command, *_contents(ctx, files)]
