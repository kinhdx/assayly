"""The JavaScript and TypeScript files of a target, and what their projects say about them.

Which file an import means, which files a test runner loads first, and how Prisma connects are
written in ``package.json``, ``tsconfig.json``, the runner's configuration and ``schema.prisma``.
"""

from __future__ import annotations

import json
import posixpath
import re
from pathlib import Path, PurePosixPath
from typing import Any

from pydantic import ValidationError

from assayly.models import Location
from assayly.packs.app._isolation_javascript import DATABASE_VARIABLE, SUFFIXES, Prisma
from assayly.packs.app._isolation_records import MAX_BYTES, names_target
from assayly.packs.app._tools import TEST_PATH, iter_files

_CONFIG = re.compile(r"(^|/)(jest|vitest|vite|playwright)([.-][\w.-]*)?\.[cm]?[jt]s$")
_JEST_JSON = re.compile(r"^([\w.-]+[.-])?jest([.-][\w.-]*)?\.json$")
# A program a test command starts first, and what in it says that it makes a server or database.
_STARTED = re.compile(
    r"(?:^|[\s\"'=])((?:\.{1,2}/)*[\w@.-]+(?:/[\w@.-]+)*\.(?:sh|bash|[cm]?[jt]s))\b"
)
_RUNNER = re.compile(
    r"(?<![\w./-])(vitest|jest|mocha|ava|tap|playwright|cypress|bun\s+test|node\s+(-\S+\s+)*--test)\b"
)
_CONTAINER = re.compile(r"(?i)\bdocker([ -]compose|\s+run)\b|\btestcontainers\b")
_MAKES_TARGET = re.compile(
    r"(?i)\bdocker([ -]compose|\s+run)\b|\btestcontainers\b|\bcreatedb\b"
    r"|\bcreate\s+database\b|\.env\.test\b|\bexport\s+(\w+_)?DATABASE_URL="
)
# Containers for a database, by the name of the script or of a file for Docker Compose.
_FOR_DATABASE = re.compile(
    r"(?i)(^|[^a-z])(db|database|postgres(ql)?|pg|mysql|mariadb)([^a-z]|$)|[.-]test\b"
)
_RUNS_SCRIPT = re.compile(r"\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:-s\s+)?([\w:.-]+)")
_CONFIG_OPTION = re.compile(r"(?:\s--config|\s-c)[\s=]+[\"']?([\w@./-]+)")
_MAX_SCRIPTS = 200  # test commands read in one package.json
_MAX_COMMAND = 5_000  # characters of one
_COMMENTS = re.compile(r'("(?:[^"\\]|\\.)*(?:"|\Z))|//[^\n]*|/\*.*?(?:\*/|\Z)', re.S)
_TRAILING_COMMA = re.compile(r",(\s*[}\]])")
_ASSIGNED = re.compile(r"(?:^|\s)([A-Z][A-Z0-9_]*)=[^\s$]")
_TEST_FILE = re.compile(r"\.env\.(test|testing|ci)\b")
_DATASOURCE = re.compile(r"\bdatasource\s+\w+\s*\{([^{}]*)\}")
_SETUP_KEYS = ("setupFiles", "setupFilesAfterEnv", "globalSetup", "globalTeardown")


def script_name(rel: str) -> str:
    """The name a file goes by among imports; dots separate names, so it has none."""
    return rel.replace(".", "|")


class ScriptFiles:
    def __init__(self, target: Path) -> None:
        self.files: dict[str, Path] = {}
        self.package_setups: dict[str, list[str]] = {}  # folder -> files named in package.json
        # Folders whose test command sets the target -> whether for end-to-end tests only.
        self.test_commands: dict[str, bool] = {}
        # Folder, whether for end-to-end tests only, and a program its test command starts first.
        self._started: dict[tuple[str, bool, str], None] = {}
        self.named_configs: list[tuple[str, str]] = []  # folder, `--config` of its test command
        self._packages: dict[str, str] = {}  # name of a package of the project -> its folder
        self._mains: dict[str, list[str]] = {}  # folder -> entry points
        self._paths: dict[str, list[tuple[str, list[str]]]] = {}  # folder -> import aliases
        self._prisma: dict[str, Prisma] = {}  # folder of the package -> its schema
        for pattern in ("*.[jt]s*", "*.[cm][jt]s"):
            for path in iter_files(target, pattern=pattern):
                rel = path.relative_to(target).as_posix()
                if path.suffix.lower() in SUFFIXES:
                    self._add(rel, path)
                elif path.name == "package.json":
                    self._package(rel, _json(path))
                elif _JEST_JSON.match(path.name):
                    self._jest(str(PurePosixPath(rel).parent), _json(path))
                elif re.match(r"[jt]sconfig.*\.json$", path.name):
                    self._aliases(rel, _json(path))
        self._wrapped(target)
        for path in iter_files(target, pattern="*.prisma"):
            self._schema(path.relative_to(target).as_posix(), path)
        # Folders with an environment file that tests load.
        self.test_files = {
            str(path.relative_to(target).parent.as_posix())
            for path in iter_files(target, pattern=".env.test*")
        }
        self.named = {script_name(rel): rel for rel in self.files}
        self.configs = [rel for rel in self.files if _CONFIG.search(rel)]

    def _add(self, rel: str, path: Path) -> None:
        if rel.endswith((".d.ts", ".d.mts", ".d.cts", ".min.js")):
            return
        try:
            Location(path=rel)
        except ValidationError:  # a name the report cannot hold
            return
        self.files[rel] = path

    def _package(self, rel: str, data: dict[str, Any]) -> None:
        folder = str(PurePosixPath(rel).parent)
        if isinstance(name := data.get("name"), str):
            self._packages[name] = folder
        self._mains[folder] = [
            data[key]
            for key in ("source", "types", "module", "main")
            if isinstance(data.get(key), str)
        ]
        scripts = data.get("scripts")
        scripts = {
            name: command[:_MAX_COMMAND]
            for name, command in (scripts.items() if isinstance(scripts, dict) else ())
            if isinstance(command, str)
        }
        tests = [name for name in scripts if re.search(r"(^|[:_-])(test|e2e)", name)]
        for name in tests[:_MAX_SCRIPTS]:
            # `pretest`, and what `npm run db:up && vitest` runs first.
            command = _RUNS_SCRIPT.sub(
                lambda found: scripts.get(found.group(1), found.group()), scripts[name], count=10
            )
            command = f"{scripts.get(f'pre{name}', '')} ; {command}"
            only_e2e = "e2e" in name and any("e2e" not in other for other in tests)
            runs_tests = name == "test" or _RUNNER.search(command)
            contained = _CONTAINER.search(command) and (
                runs_tests or _FOR_DATABASE.search(f"{name.partition(':')[2]} {command}")
            )
            if (
                _TEST_FILE.search(command)
                or contained
                or any(map(_sets, _ASSIGNED.findall(command)))
            ):
                self._sets_target(folder, only_e2e)
            before = _RUNNER.split(command, maxsplit=1)[0]
            self._started |= {(folder, only_e2e, found): None for found in _STARTED.findall(before)}
            for config in _CONFIG_OPTION.findall(command):
                self.named_configs.append((folder, _join(folder, config)))
        if isinstance(jest := data.get("jest"), dict):
            self._jest(folder, jest)

    def _sets_target(self, folder: str, only_e2e: bool) -> None:
        self.test_commands[folder] = only_e2e and self.test_commands.get(folder, True)

    def _jest(self, folder: str, options: dict[str, Any]) -> None:
        """Note the setup files that options of Jest name, relative to its root folder."""
        projects = options.get("projects")
        parts = [p for p in projects if isinstance(p, dict)] if isinstance(projects, list) else []
        for part in [options, *parts]:
            root = part.get("rootDir")
            root = _join(folder, root) if isinstance(root, str) else folder
            place = root if len(parts) > 1 and part is not options else folder
            for key in _SETUP_KEYS:
                values = part.get(key)
                for value in values if isinstance(values, list) else [values]:
                    if isinstance(value, str):
                        name = _join(root, value.replace("<rootDir>", ".").lstrip("/"))
                        self.package_setups.setdefault(place, []).append(name)

    def _wrapped(self, target: Path) -> None:
        """Note the packages whose test command runs a script that makes a database first."""
        shell: dict[str, Path] = {}
        if any(name.endswith("sh") for *_, name in self._started):
            for path in iter_files(target, pattern="*.*sh"):
                shell[path.relative_to(target).as_posix()] = path
        makes: dict[str, bool] = {}
        for folder, only_e2e, name in self._started:
            rel = _join(folder, name)
            if rel not in makes:
                program = shell.get(rel)
                if program is None and not TEST_PATH.search(rel):
                    program = self.files.get(rel)
                makes[rel] = program is not None and _makes_target(program)
            if makes[rel]:
                self._sets_target(folder, only_e2e)

    def _aliases(self, rel: str, data: dict[str, Any]) -> None:
        options = data.get("compilerOptions")
        paths = options.get("paths") if isinstance(options, dict) else None
        if not isinstance(options, dict) or not isinstance(paths, dict):
            return
        folder = str(PurePosixPath(rel).parent)
        base = options.get("baseUrl")
        root = _join(folder, base if isinstance(base, str) else ".")
        for alias, targets in paths.items():
            if isinstance(targets, list):
                found = [_join(root, t) for t in targets if isinstance(t, str)]
                self._paths.setdefault(folder, []).append((alias, found))

    def _schema(self, rel: str, path: Path) -> None:
        try:
            text = path.read_text("utf-8", "replace") if path.stat().st_size <= MAX_BYTES else ""
        except OSError:
            return
        source = _DATASOURCE.search(re.sub(r"(?m)//.*$", "", text))
        if source is None:
            return
        body = source.group(1)
        prisma = Prisma(
            local=bool(re.search(r'provider\s*=\s*"sqlite"|\burl\s*=\s*"', body)),
            variables=frozenset(re.findall(r'\burl\s*=\s*env\(\s*"(\w+)"', body)),
        )
        folder = PurePosixPath(rel).parent
        while folder.name in {"prisma", "schema"}:
            folder = folder.parent
        self._prisma[str(folder)] = prisma

    def prisma(self, rel: str) -> Prisma:
        """The schema of the nearest package above a file, or the only one of the project."""
        for folder in PurePosixPath(rel).parents:
            if (found := self._prisma.get(str(folder))) is not None:
                return found
        schemas = set(self._prisma.values())
        return schemas.pop() if len(schemas) == 1 else Prisma()

    def setup(self, folder: PurePosixPath, name: str) -> str | None:
        """The file a runner's configuration names: `<rootDir>/test/setup.ts`, `./setup`."""
        return self._file(_join(str(folder), name.replace("<rootDir>", ".").lstrip("/")))

    def resolve(self, rel: str, specifier: str) -> str | None:
        """The name of the project file an import in ``rel`` means, or None for a package."""
        found = self._find(PurePosixPath(rel).parent, specifier.split("?")[0])
        return script_name(found) if found is not None else None

    def _find(self, folder: PurePosixPath, specifier: str) -> str | None:
        if specifier.startswith("."):
            return self._file(_join(str(folder), specifier))
        above = [str(folder), *map(str, folder.parents)]
        for place in above:
            for alias, targets in self._paths.get(place, []):
                head, star, tail = alias.partition("*")
                if star and specifier.startswith(head) and specifier.endswith(tail):
                    middle = specifier[len(head) : len(specifier) - len(tail)]
                elif not star and specifier == alias:
                    middle = ""
                else:
                    continue
                for target in targets:
                    if (found := self._file(target.replace("*", middle))) is not None:
                        return found
        parts = specifier.split("/")
        cut = 2 if specifier.startswith("@") and len(parts) > 1 else 1
        package, rest = "/".join(parts[:cut]), "/".join(parts[cut:])
        if (home := self._packages.get(package)) is not None:
            return self._entry(home, rest)
        # Common aliases whose definition is elsewhere: a bundler, a configuration it extends.
        if (short := re.match(r"(@|~|#|src|app)/", specifier)) is not None:
            inside = specifier[short.end() :]
            for place in above:
                for root in ("src", "app", "."):
                    if (found := self._file(_join(place, f"{root}/{inside}"))) is not None:
                        return found
        return None

    def _entry(self, home: str, rest: str) -> str | None:
        inside = (
            [f"src/{rest}", rest] if rest else [*self._mains.get(home, []), "src/index", "index"]
        )
        # What a package publishes is built from its sources: dist/db.js from src/db.ts.
        built = [re.sub(r"^(\./)?(dist|build|lib)/", "src/", name) for name in inside]
        for name in [*inside, *built]:
            if (found := self._file(_join(home, name))) is not None:
                return found
        return None

    def _file(self, name: str) -> str | None:
        if name in self.files:
            return name
        stem = re.sub(r"(\.d)?\.[cm]?[jt]sx?$", "", name)
        for base in dict.fromkeys((name, stem)):
            for ending in (".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs"):
                for candidate in (f"{base}{ending}", _join(base, f"index{ending}")):
                    if candidate in self.files:
                        return candidate
        return None


def _sets(variable: str) -> bool:
    """Whether a variable says which database to use: DATABASE_URL, DB_HOST, DB_NAME."""
    named = names_target(variable) or variable.endswith("NAME")
    return named and bool(DATABASE_VARIABLE.search(variable))


def _makes_target(program: Path) -> bool:
    try:
        if program.stat().st_size > MAX_BYTES:
            return False
        return bool(_MAKES_TARGET.search(program.read_text("utf-8", "replace")))
    except OSError:
        return False


def _join(folder: str, name: str) -> str:
    return posixpath.normpath(posixpath.join(folder, name))


def _json(path: Path) -> dict[str, Any]:
    """A JSON file, comments and trailing commas allowed; empty when it cannot be read."""
    try:
        if path.stat().st_size > MAX_BYTES:
            return {}
        text = _COMMENTS.sub(lambda found: found.group(1) or "", path.read_text("utf-8-sig"))
        data = json.loads(_TRAILING_COMMA.sub(r"\1", text))
    except (OSError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}
