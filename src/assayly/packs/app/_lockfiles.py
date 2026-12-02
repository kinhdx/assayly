"""Reading the versions a lockfile pins: shared by app.osv and its proof tests, which embed this
file. Standard library only, and no import of assayly.

osv-scanner reads many formats; this reads the ones the standard library can parse structurally,
so a proof test never matches text loosely ("1.2.3" must not match "1.2.30"). A file of another
format gets no proof test.
"""

import json
import re
import tomllib
from collections.abc import Callable, Iterator
from typing import Any

Pins = Iterator[tuple[str, str]]  # (package name, version) as written in the file

# A requirement (PEP 508): name, optional extras, then its specifiers, markers and options.
_REQUIREMENT = re.compile(
    r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?(.*)$"
)
_REQUIREMENT_INCLUDE = re.compile(r"^\s*(?:-r|--requirement)(?:[\s=]|$)")
_VERSION = re.compile(r"[^\s()]+")
# PEP 440: [N!]N(.N)*[{a|b|rc}N][.postN][.devN][+local], with the spellings it allows.
_PEP440 = re.compile(
    r"^(?:(\d+)!)?(\d+(?:\.\d+)*)"
    r"(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?"
    r"(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?"
    r"(?:[-_.]?(dev)[-_.]?(\d*))?"
    r"(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$"
)
_PRE = {"a": "a", "alpha": "a", "b": "b", "beta": "b", "c": "rc", "rc": "rc", "pre": "rc"}
# 'version "1.0.0"' (v1), 'version: 1.0.0' (berry); yarn also reads a quoted key.
_YARN_VERSION_KEY = re.compile(r'^ {2}("?)version\1(?:[: \t]|$)')
_YARN_VERSION = re.compile(r'^ {2}("?)version\1:?[ \t]+"?([0-9A-Za-z][^"\s]*)"?[ \t]*$')


def readable(file_name: str) -> bool:
    """Whether :func:`pinned_versions` can read a file of this name."""
    return _reader(file_name) is not None


def read_pins(file_name: str, text: str) -> list[tuple[str, str]]:
    """Every (package name, version) the lockfile pins, as written.

    Raises ValueError when the file cannot be read as its format (a proof that cannot read the
    file must not pass), also for nesting too deep for the parser.
    """
    reader = _reader(file_name)
    if reader is None:
        raise ValueError(f"{file_name} is not a lockfile format assayly can read")
    try:
        return list(reader(text))
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError) as exc:
        raise ValueError(f"{file_name} could not be read: {type(exc).__name__}") from exc


def versions_of(pins: list[tuple[str, str]], ecosystem: str, name: str) -> set[str]:
    """The normalised versions of ``name`` among the pins (raises ValueError on odd versions)."""
    wanted = normalise_name(ecosystem, name)
    return {
        normalise_version(ecosystem, version)
        for found, version in pins
        if normalise_name(ecosystem, found) == wanted
    }


def pinned_versions(file_name: str, text: str, ecosystem: str, name: str) -> set[str]:
    """The normalised versions of ``name`` that the lockfile pins (ValueError if unreadable)."""
    return versions_of(read_pins(file_name, text), ecosystem, name)


def normalise_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503
    return name.lower() if ecosystem == "crates.io" else name


def normalise_version(ecosystem: str, version: str) -> str:
    """Versions as compared. For PyPI, every spelling PEP 440 treats as the same version gives the
    same string: 2.10 == 2.10.0 == 0!2.10, 1.0-rc1 == 1.0rc1, 1.0-1 == 1.0.post1. For npm and
    crates.io (semver): v1.2.3 == =1.2.3 == 1.2.3+build."""
    version = version.strip()
    if ecosystem in ("npm", "crates.io"):
        # semver as npm cleans it: a leading "v" or "=" and build metadata do not count.
        return version.lstrip("=v \t").split("+", 1)[0].lower()
    if ecosystem != "PyPI":
        return version
    version = version.lower().removeprefix("v")
    found = _PEP440.match(version)
    if not found:
        return version
    epoch, release, pre, pre_n, post_implicit, post, post_n, dev, dev_n, local = found.groups()
    parts = [int(p) for p in release.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    text = (f"{int(epoch)}!" if epoch and int(epoch) else "") + ".".join(map(str, parts))
    if pre:
        text += f"{_PRE.get(pre, 'rc')}{int(pre_n or 0)}"
    if post_implicit is not None or post:
        text += f".post{int(post_implicit or post_n or 0)}"
    if dev:
        text += f".dev{int(dev_n or 0)}"
    if local:
        text += "+" + re.sub(r"[-_]", ".", local)
    return text


def _reader(file_name: str) -> "Callable[[str], Pins] | None":
    if file_name in ("package-lock.json", "npm-shrinkwrap.json"):
        return _npm_lock
    if file_name == "yarn.lock":
        return _yarn_lock
    if file_name in ("poetry.lock", "uv.lock", "pdm.lock", "Cargo.lock"):
        return _toml_packages
    if file_name == "Pipfile.lock":
        return _pipfile_lock
    if file_name.endswith(".txt"):
        return _requirements
    return None


def _object(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("unexpected structure")
    return value


def _npm_lock(text: str) -> Pins:
    data = _object(json.loads(text))
    for key, entry in _object(data.get("packages", {})).items():
        entry = _object(entry)
        if not key or entry.get("link") or "version" not in entry:
            continue
        # An alias installs a package under another name; "name" is the package installed.
        yield str(entry.get("name") or key.rsplit("node_modules/", 1)[-1]), str(entry["version"])
    yield from _npm_v1(_object(data.get("dependencies", {})))


def _npm_v1(dependencies: dict[str, Any]) -> Pins:
    for name, entry in dependencies.items():
        entry = _object(entry)
        version = str(entry.get("version", ""))
        if version.startswith("npm:"):  # alias: "npm:real-name@1.2.3"
            real, _, version = version[4:].rpartition("@")
            yield real, version
        elif version:
            yield name, version
        yield from _npm_v1(_object(entry.get("dependencies", {})))


def _yarn_lock(text: str) -> Pins:
    """Entries of a yarn.lock (v1 or berry). Anything that is not one is an error, not a pass:
    merge conflict markers, an entry without a version, a malformed version."""
    names: list[str] | None = None  # the entry being read, until its version
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        if not line[0].isspace():
            if not line.endswith(":") or names:
                raise ValueError("an entry without a version")
            names = [_yarn_name(spec) for spec in line[:-1].split(",")]
        elif names is not None and _YARN_VERSION_KEY.match(line):
            found = _YARN_VERSION.match(line)
            if not found:
                raise ValueError("a malformed version")
            yield from ((name, found.group(2)) for name in names if name != "__metadata")
            names = None
    if names:
        raise ValueError("an entry without a version")


def _yarn_name(spec: str) -> str:
    """The package of a yarn.lock key such as '"@scope/pkg@^1.0.0"' or 'pkg@npm:1.0.0'.

    An alias ('alias@npm:real@^1.0.0') installs the real package, which is what osv-scanner names.
    """
    spec = spec.strip().strip('"')
    at = spec.find("@", 1)
    if at <= 0:
        return spec
    rest = spec[at + 1 :]
    if rest.startswith("npm:") and rest.find("@", 5) > 0:
        return _yarn_name(rest[4:])
    return spec[:at]


def _toml_packages(text: str) -> Pins:
    packages = tomllib.loads(text).get("package", [])
    if not isinstance(packages, list):
        raise ValueError("unexpected structure")
    for package in packages:
        package = _object(package)
        if "name" in package and "version" in package:
            yield str(package["name"]), str(package["version"])


def _pipfile_lock(text: str) -> Pins:
    data = _object(json.loads(text))
    for section in ("default", "develop"):
        for name, entry in _object(data.get(section, {})).items():
            version = str(_object(entry).get("version", ""))
            if version.startswith("=="):
                yield name, version.lstrip("=")


def _requirements(text: str) -> Pins:
    # pip joins a line ending in a backslash with the next one.
    for raw in re.sub(r"\\\r?\n", " ", text).splitlines():
        line = raw.split(" #", 1)[0]
        if _REQUIREMENT_INCLUDE.match(line):
            # Installing this file installs the included one too: a pin moved there is still
            # pinned, so a file with includes cannot show that a pin is gone.
            raise ValueError("includes another requirements file")
        found = _REQUIREMENT.match(line)
        if not found:
            continue
        specifiers = found.group(2).split(";", 1)[0].split(" --", 1)[0]
        if specifiers.lstrip().startswith("@"):
            continue  # a direct reference: no registry version
        # "name==1.0", "name (==1.0)", "name>=1,==1.0": an exact pin anywhere in the list.
        for specifier in specifiers.split(","):
            specifier = specifier.strip().strip("()").strip()
            if specifier.startswith("=="):
                version = specifier.lstrip("=").strip()
                if not _VERSION.fullmatch(version):
                    raise ValueError("a malformed pin")  # pip rejects the whole file
                yield found.group(1), version
