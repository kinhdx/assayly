"""Generate src/assayly/packs/app/rules/py-cors.yaml.

Flask-CORS resolves each setting per resource with this precedence: resource options, then
CORS() keyword arguments, then app.config["CORS_*"], then its defaults (any origin, no
credentials). Writing every combination by hand is error-prone, so the rules are generated here
as Semgrep `match` formulas (that syntax can negate a pattern that has metavariable conditions).

A setting inherited from app.config is only trusted when the file shows all of it: the app is
created with Flask(...) in the same scope as the CORS() call, every CORS_* key is written once
with a literal value, and nothing else (a loader, a non-literal update, a conditional block, an
alias of app.config) may have changed the configuration before the call. Otherwise the confirmed
rules stay silent and py-cors-config-rewritten asks for a review.

    uv run python scripts/generate_py_cors_rules.py          # rewrite the rule file
    uv run python scripts/generate_py_cors_rules.py --check  # exit 1 if it is out of date
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

OUT = Path(__file__).resolve().parents[1] / "src/assayly/packs/app/rules/py-cors.yaml"

Formula = Any  # a pattern string or a dict in Semgrep's `match` syntax

# Ways a Flask-CORS extension is bound to an app; $APP is the app expression.
CALL_FORMS = (
    "flask_cors.CORS($APP, ...)",
    "flask_cors.CORS(..., app=$APP, ...)",
    "$EXT.init_app($APP, ...)",
)
CALL: Formula = {
    "any": [
        CALL_FORMS[0],
        CALL_FORMS[1],
        # Only an extension created without options: init_app merges the constructor's options.
        {"all": [CALL_FORMS[2], {"inside": "$EXT = flask_cors.CORS()\n..."}]},
    ]
}
CROSS_ORIGIN = "flask_cors.cross_origin(...)"
# Any call; used as the positive term of a conjunction that only filters the matched call.
ANY_CALL = "$CALLEE(...)"
# The same for a Flask-CORS binding. It binds $APP, so that negated app.config patterns in the
# conjunction only consider the configuration of this app.
APP_CALL: Formula = {"any": list(CALL_FORMS)}
# A **expansion may set any option, so the call's own settings are unresolved.
SPREAD_CALL = "$CALLEE(..., **$KWARGS, ...)"

# Literal values that mean "any origin" (flask-cors rewrites "*" to the regex ".*").
WILD = (
    '"*"',
    '".*"',
    '[..., "*", ...]',
    '[..., ".*", ...]',
    '(..., "*", ...)',
    '(..., ".*", ...)',
    '{..., "*", ...}',
)
# app.config["CORS_ORIGINS"] = None is skipped by flask-cors, so the default (any origin) applies.
CONFIG_WILD = (*WILD, "None")
# Resources given as paths: a path, or a list or tuple of paths. flask-cors applies no CORS for an
# empty string, list or tuple (or one holding only empty strings), so at least one non-empty literal
# path is required. (A regex on a string metavariable sees its content.)
PATHS = ('"$PATH_ITEM"', '[..., "$PATH_ITEM", ...]', '(..., "$PATH_ITEM", ...)')
NON_EMPTY_PATH = [{"metavariable": "$PATH_ITEM", "regex": "."}]
MAPPING = "{..., $ROUTE: $OPTIONS, ...}"
# A configuration value the rules can read is built only from literals; any other part (a name, a
# call, an attribute) makes a value written to a CORS_* key unresolved. (metavariable-regex sees a
# string literal without its quotes, so literals are told apart with patterns.)
NONLITERAL_PART: Formula = {
    "all": [
        "$VALUE_PART",
        *({"not": literal} for literal in ('"$STR"', "[...]", "($TUPLE_ITEM, ...)", "{...}")),
        *({"not": constant} for constant in ("True", "False", "None")),
    ]
}
# A statement before the call that may change app.config in a way the rules cannot follow.
# Function and class definitions do not run there. (The text test for "config" is a cheap filter
# that runs before the pattern conditions.)
BLOCK = r"^(?!(?:async\s+)?def\b|class\b|@)"
CANDIDATE = r"^(?=[\s\S]*\bconfig\b)" + BLOCK[1:]
# Calls that receive the app and are known not to change CORS settings: Flask extensions and a
# few builtins. Any other call that receives the app before CORS() may configure it.
KNOWN_APP_USERS = (
    "CORS|SQLAlchemy|Migrate|LoginManager|CSRFProtect|Bootstrap|Bootstrap5|Mail|Babel|"
    "JWTManager|Api|SocketIO|Talisman|Marshmallow|Session|Cache|Limiter|Compress|Swagger|"
    "Moment|Admin|Bcrypt|DebugToolbarExtension|"
    "print|len|isinstance|repr|str|id|type|hasattr|getattr|vars"
)
_SIMPLE_HELPER = [{"metavariable": "$HELPER", "regex": f"^(?!(?:{KNOWN_APP_USERS})$)\\w+$"}]
_QUALIFIED_HELPER = [
    {"metavariable": "$HELPER", "regex": f"^(?!(?:init_app|{KNOWN_APP_USERS})$)\\w+$"}
]
# A call that hands the app to a helper, positionally or by keyword. Flask-CORS itself, under any
# imported name, does not count. (A metavariable-regex only sees a simple name, so a qualified
# callee is judged by its last name.)
HELPER_FORMS: list[tuple[str, list[dict[str, Any]]]] = [
    ("$HELPER(..., $APP, ...)", _SIMPLE_HELPER),
    ("$HELPER(..., $HELPER_KEYWORD=$APP, ...)", _SIMPLE_HELPER),
    ("$HELPER_OWNER.$HELPER(..., $APP, ...)", _QUALIFIED_HELPER),
    ("$HELPER_OWNER.$HELPER(..., $HELPER_KEYWORD=$APP, ...)", _QUALIFIED_HELPER),
]
# The same as statements before the call (the region runs to the end of the block), and inside a
# compound statement (if/try/with/...) before the call.
HELPER_CALLS: list[Formula] = [
    {"all": [f"{form}\n...", {"not": "flask_cors.CORS(...)\n..."}], "where": where}
    for form, where in HELPER_FORMS
]
HELPER_IN_BLOCK: list[Formula] = [
    {"all": [form, {"not": "flask_cors.CORS(...)"}], "where": where} for form, where in HELPER_FORMS
]
COMPOUND = r"(?:(?:if|elif|for|while|try|async|with|match)\b|[^\n]*:[ \t]*(?:#[^\n]*)?\n)"
UNREADABLE_CONFIG: list[Formula] = [
    # A loader or setdefault; get() only reads.
    {
        "all": ["$APP.config.$METHOD(...)"],
        "where": [{"metavariable": "$METHOD", "regex": "^(?!(?:update|get)$)"}],
    },
    # A positional update argument other than a literal dict.
    {"all": ["$APP.config.update($UPDATE_ARG, ...)", {"not": "$APP.config.update({...}, ...)"}]},
    "$APP.config.update(..., **$UPDATE_SPREAD, ...)",
    "$APP.config.update({..., **$UPDATE_SPREAD, ...}, ...)",
    "$APP.config |= $CONFIG_MERGE",
    "$APP.config = $CONFIG_REPLACEMENT",
    "$APP.config[$CONFIG_KEY] += $CONFIG_VALUE",
    "del $APP.config[$CONFIG_KEY]",
    # The configuration handed to other code, or kept under another name.
    "$CONFIG_ALIAS = $APP.config",
    "$CONFIG_USER(..., $APP.config, ...)",
    # A computed key.
    {
        "all": [
            "$APP.config[$CONFIG_KEY] = $CONFIG_VALUE",
            {"not": '$APP.config["$KEY_NAME"] = $CONFIG_VALUE'},
        ]
    },
]


def kw(name: str, value: str) -> str:
    """The matched call passes NAME=VALUE (keyword arguments match in any order)."""
    return f"$CALLEE(..., {name}={value}, ...)"


def inside(code: str) -> Formula:
    return {"inside": f"{code}\n..."}


def not_inside(code: str) -> Formula:
    return {"not": inside(code)}


def config_writes(key: str, value: str) -> tuple[str, ...]:
    """The ways to set app.config[KEY] = VALUE: subscript, keyword update, mapping update."""
    return (
        f'$APP.config["{key}"] = {value}',
        f"$APP.config.update(..., {key}={value}, ...)",
        f'$APP.config.update({{..., "{key}": {value}, ...}}, ...)',
    )


def unreadable_before_call() -> list[Formula]:
    """Before the call: a compound statement (if/try/with/for/...) that touches app.config, or a
    statement that changes it in a way the rules cannot read. A compound statement that contains
    the call itself counts too (its writes may come before the call). Function and class
    definitions do not count, but a call that receives the app (other than a known extension)
    does: the helper may configure it.

    Used with `inside`: the region runs from such a statement to the end of its block, which is
    cheaper than pairing every statement with every later call.
    """
    out: list[Formula] = []
    for sequence in ("$STMT\n...",):
        out.append(
            {
                "all": [sequence],
                "where": [
                    {"metavariable": "$STMT", "regex": CANDIDATE + COMPOUND},
                    {"metavariable": "$STMT", "pattern": "$APP.config"},
                ],
            }
        )
        out.append(
            {
                "all": [sequence],
                "where": [
                    {"metavariable": "$STMT", "regex": CANDIDATE},
                    {"metavariable": "$STMT", "any": UNREADABLE_CONFIG},
                ],
            }
        )
    out.extend(HELPER_CALLS)
    out.append(
        {
            "all": ["$STMT\n..."],
            "where": [
                {"metavariable": "$STMT", "regex": BLOCK + COMPOUND},
                {"metavariable": "$STMT", "any": HELPER_IN_BLOCK},
            ],
        }
    )
    return out


def written_twice(key: str) -> list[Formula]:
    """app.config[KEY] written at least twice before the call (any values or forms), including
    one update() call that passes KEY both in its mapping and as a keyword (the keyword wins)."""
    return [
        *(
            f"{first}\n...\n{later}\n..."
            for first in config_writes(key, "$FIRST")
            for later in config_writes(key, "$LATER")
        ),
        f'$APP.config.update({{..., "{key}": $FIRST, ...}}, ..., {key}=$LATER, ...)\n...',
    ]


ANCHOR = "$APP = flask.Flask(...)\n..."
FUNCTIONS = ("def $FUNC(...):\n  ...", "async def $FUNC(...):\n  ...")
FUNCTIONS_WITH_ANCHOR = tuple(
    f"{d} $FUNC(...):\n  ...\n  $APP = flask.Flask(...)\n  ..." for d in ("def", "async def")
)
# A call in a function nested in another function, or in a lambda: it may run after later
# configuration.
NESTED: list[Formula] = [
    "lambda $...LAMBDA_PARAMS: $LAMBDA_BODY",
    *(
        {
            "all": [
                f"{outer} $OUTER(...):\n  ...\n  {inner} $INNER(...):\n    $...NESTED_BODY\n  ..."
            ],
            "where": [{"focus": "$...NESTED_BODY"}],
        }
        for outer in ("def", "async def")
        for inner in ("def", "async def")
    ),
]
# The app is created in the same scope as the call: both at module level, or both in one function.
SAME_SCOPE: list[Formula] = [
    {"inside": ANCHOR},
    *({"not": {"inside": f}} for f in NESTED),
    {
        "any": [
            {"all": [APP_CALL, *({"not": {"inside": f}} for f in FUNCTIONS)]},
            *({"all": [APP_CALL, {"inside": f}]} for f in FUNCTIONS_WITH_ANCHOR),
        ]
    },
]
# The negation of SAME_SCOPE, as alternatives.
OTHER_SCOPE: list[Formula] = [
    {"all": [APP_CALL, {"not": {"inside": ANCHOR}}]},
    *({"all": [APP_CALL, {"inside": f}]} for f in NESTED),
    {
        "all": [
            APP_CALL,
            {"any": [{"all": [APP_CALL, {"inside": f}]} for f in FUNCTIONS]},
            *({"not": {"inside": f}} for f in FUNCTIONS_WITH_ANCHOR),
        ]
    },
]


def config_readable() -> list[Formula]:
    """The app is created in the same scope as the call and nothing before the call changes its
    configuration in a way the rules cannot read."""
    return [*SAME_SCOPE, *({"not": {"inside": f}} for f in unreadable_before_call())]


def value_var(key: str) -> str:
    """A metavariable for the value written to KEY (distinct per key: one statement may write
    several keys, and a shared name would have to unify)."""
    return f"$VALUE_{key}"


def key_unresolved(key: str) -> list[Formula]:
    """Alternatives under which app.config[KEY], as the file shows it, may not be what the call
    inherits: written twice, or written with a value that is not a literal."""
    var = value_var(key)
    return [
        *({"all": [APP_CALL, {"inside": code}]} for code in written_twice(key)),
        *(
            {
                "all": [APP_CALL, inside(write)],
                "where": [{"metavariable": var, **NONLITERAL_PART}],
            }
            for write in config_writes(key, var)
        ),
    ]


# A value shape: a pattern for the written value, and an optional where clause on it.
Shape = tuple[str, list[dict[str, Any]] | None]


def config_value(key: str, shapes: list[Shape], *, absent: bool) -> Formula:
    """app.config[KEY] holds a value of one of SHAPES, or, if ABSENT, is never set. It must be
    written at most once, with a literal value. Only used together with config_readable().

    (A metavariable-regex only sees literal atoms, so containers are told apart with patterns,
    and a regex is applied to their elements.)
    """
    var = value_var(key)
    options: list[Formula] = []
    for pattern, where in shapes:
        for write in config_writes(key, pattern):
            option: dict[str, Any] = {"all": [APP_CALL, inside(write)]}
            if where:
                option["where"] = where
            options.append(option)
    if absent:
        options.append({"all": [APP_CALL, *(not_inside(w) for w in config_writes(key, var))]})
    nonliteral = [
        {
            "not": {
                "inside": {
                    "all": [f"{write}\n..."],
                    "where": [{"metavariable": var, **NONLITERAL_PART}],
                }
            }
        }
        for write in config_writes(key, var)
    ]
    return {
        "all": [
            APP_CALL,
            *({"not": {"inside": code}} for code in written_twice(key)),
            *nonliteral,
            {"any": options},
        ]
    }


# Any origin: the string "*" or ".*", None, or a list, tuple or set with such an element (a "*"
# nested deeper is not an origin of its own). A regex sees a string without its quotes.
# (A raw string such as r".*" may be seen with its prefix and quotes.)
_STAR = [{"metavariable": "$WILD_ELEMENT", "regex": r"""^(?:[rRuUfF]{0,2}["'])?\.?\*["']?$"""}]
WILD_SHAPES: list[Shape] = [
    ("$WILD_ELEMENT", _STAR),
    ("None", None),
    ("[..., $WILD_ELEMENT, ...]", _STAR),
    ("(..., $WILD_ELEMENT, ...)", _STAR),
    ("{..., $WILD_ELEMENT, ...}", _STAR),
]
# A path or a list or tuple of paths (not a mapping).
PATHS_SHAPES: list[Shape] = [(p, NON_EMPTY_PATH) for p in PATHS]
MAPPING_SHAPES: list[Shape] = [(MAPPING, None)]


def credentials_shapes(cred: bool) -> list[Shape]:
    # The whole value: a list such as [False] is truthy.
    return [("True", None)] if cred else [("False", None), ("None", None)]


def inherited(name: str, key: str, shapes: list[Shape], *, absent: bool) -> Formula:
    return {
        "all": [
            {"not": kw(name, f"$INHERITED_{name.upper()}")},
            config_value(key, shapes, absent=absent),
        ]
    }


def call_origins_wild(config: bool) -> Formula:
    """The call-level origins are any origin: the keyword, else app.config, else the default."""
    options: list[Formula] = [kw("origins", w) for w in WILD]
    if config:
        options.append(inherited("origins", "CORS_ORIGINS", WILD_SHAPES, absent=True))
    return {"any": options}


def call_credentials(cred: bool, config: bool) -> Formula:
    """The call-level credentials equal CRED: the keyword, else app.config, else the default."""
    options: list[Formula] = [kw("supports_credentials", str(cred))]
    if config:
        shapes = credentials_shapes(cred)
        options.append(
            inherited("supports_credentials", "CORS_SUPPORTS_CREDENTIALS", shapes, absent=not cred)
        )
    return {"any": options}


def path_scopes(config: bool) -> Formula:
    """Resources given as paths (or not at all): every scope uses the call-level settings."""
    options: list[Formula] = [{"all": [kw("resources", p)], "where": NON_EMPTY_PATH} for p in PATHS]
    if config:
        options.append(inherited("resources", "CORS_RESOURCES", PATHS_SHAPES, absent=True))
    return {"any": options}


def resource_entries(config: bool) -> Formula:
    """Bind $OPTIONS to one resource entry: from CORS(resources=...), or, when the call has none,
    from app.config["CORS_RESOURCES"]. A ** expansion in the mapping may replace any entry."""
    spread = "{..., **$MAP_SPREAD, ...}"
    options: list[Formula] = [{"all": [kw("resources", MAPPING), {"not": kw("resources", spread)}]}]
    if config:
        options.append(
            {
                "all": [
                    inherited("resources", "CORS_RESOURCES", MAPPING_SHAPES, absent=False),
                    *(not_inside(w) for w in config_writes("CORS_RESOURCES", spread)),
                ]
            }
        )
    return {"any": options}


def entry(origins: str, cred: bool | None) -> dict[str, Any]:
    """A where clause on $OPTIONS: its origins ("wild" or "none") and credentials (CRED, or None
    for an entry without the key, which inherits the call-level value)."""
    terms: list[Formula] = []
    if origins == "wild":
        terms.append({"any": [f'{{..., "origins": {w}, ...}}' for w in WILD]})
    else:
        terms += ["{...}", {"not": '{..., "origins": $ENTRY_ORIGINS, ...}'}]
    terms.append({"not": "{..., **$ENTRY_SPREAD, ...}"})
    if cred is None:
        terms.append({"not": '{..., "supports_credentials": $ENTRY_CREDENTIALS, ...}'})
    else:
        terms.append(f'{{..., "supports_credentials": {cred}, ...}}')
    return {"metavariable": "$OPTIONS", "all": terms}


# The call leaves send_wildcard unset or turns it off; a computed value is unknown.
_NOT_FALSE = {"all": ["$SEND_WILDCARD_PART", {"not": "False"}]}
NO_SEND_WILDCARD: Formula = {
    "not": {
        "all": [kw("send_wildcard", "$SEND_WILDCARD")],
        "where": [{"metavariable": "$SEND_WILDCARD", **_NOT_FALSE}],
    }
}


def effective_send_wildcard_off(cred: bool, alternative: dict[str, Any]) -> Formula:
    """For credentialed scopes: flask-cors refuses send_wildcard together with credentials, so a
    resource entry only counts when its effective send_wildcard is off: the entry sets it to False,
    or the entry leaves it unset and the call does not enable it."""
    if not cred:
        return alternative
    clause = alternative["where"][0]
    own_off = {**clause, "all": [*clause["all"], '{..., "send_wildcard": False, ...}']}
    unset = {
        **clause,
        "all": [*clause["all"], {"not": '{..., "send_wildcard": $ENTRY_SEND_WILDCARD, ...}'}],
    }
    return {
        "any": [
            {"all": alternative["all"], "where": [own_off]},
            {"all": [*alternative["all"], NO_SEND_WILDCARD], "where": [unset]},
        ]
    }


def flask_scopes(cred: bool, config: bool) -> list[Formula]:
    """Resource scopes that admit any origin with credentials CRED. Without CONFIG only the
    call's own arguments count; with it, inherited app.config settings count too."""
    entries = resource_entries(config)
    origins = call_origins_wild(config)
    credentials = call_credentials(cred, config)
    paths = path_scopes(config)
    if cred:
        paths = {"all": [paths, NO_SEND_WILDCARD]}

    def on_entry(*terms: Formula, origins_kind: str, own: bool) -> Formula:
        alternative = {
            "all": [*terms, entries],
            "where": [entry(origins_kind, cred if own else None)],
        }
        return effective_send_wildcard_off(cred, alternative)

    # Factored so that the inherited origins (the most expensive part) appear once.
    return [
        # A wildcard on a resource entry: its own credentials, or the call-level ones.
        on_entry(origins_kind="wild", own=True),
        on_entry(credentials, origins_kind="wild", own=False),
        # Scopes that use the call-level origins.
        {
            "all": [
                origins,
                {
                    "any": [
                        # An entry without origins, with its own credentials.
                        on_entry(origins_kind="none", own=True),
                        # An entry without origins or credentials, or path scopes: the
                        # call-level credentials apply.
                        {
                            "all": [
                                credentials,
                                {
                                    "any": [
                                        on_entry(origins_kind="none", own=False),
                                        paths,
                                    ]
                                },
                            ]
                        },
                    ]
                },
            ]
        },
    ]


def flask(cred: bool) -> Formula:
    exclusions: list[Formula] = [
        {"not": SPREAD_CALL},
        # flask-cors refuses send_wildcard with credentials in the call's own options at startup,
        # whatever the resource entries say.
        # (A send_wildcard that is not literally False is treated as possibly on.)
        {
            "not": {
                "all": [
                    "$CALLEE(..., send_wildcard=$SEND_WILDCARD, ..., "
                    "supports_credentials=True, ...)"
                ],
                "where": [{"metavariable": "$SEND_WILDCARD", **_NOT_FALSE}],
            }
        },
    ]
    if cred:
        # A send_wildcard setting in app.config may make flask-cors refuse credentials at
        # startup, or not apply; a credentialed scope is not confirmed after any such write.
        exclusions += [
            not_inside(w) for w in config_writes("CORS_SEND_WILDCARD", "$SEND_WILDCARD_SETTING")
        ]
    decorator = {
        "all": [
            CROSS_ORIGIN,
            {"any": [kw("origins", w) for w in WILD]},
            kw("supports_credentials", str(cred)),
            *exclusions,
            # flask-cors refuses send_wildcard together with credentials.
            *([NO_SEND_WILDCARD] if cred else []),
        ]
    }
    return {
        "any": [
            {"all": [CALL, *exclusions, {"any": flask_scopes(cred, config=False)}]},
            {
                "all": [
                    CALL,
                    *exclusions,
                    *config_readable(),
                    {"any": flask_scopes(cred, config=True)},
                ]
            },
            decorator,
        ]
    }


def wildcard_entry() -> Formula:
    """An explicit wildcard resource entry admits any origin whatever the credentials: report it
    as a wildcard when the inherited credentials cannot be read (the review rules cover them).
    A rule of its own, so that the wildcard rule stays within Semgrep's per-rule timeout."""
    exclusions: list[Formula] = [{"not": SPREAD_CALL}, NO_SEND_WILDCARD]
    explicit_entries = resource_entries(config=False)
    return {
        "all": [
            CALL,
            *exclusions,
            {"not": kw("supports_credentials", "$CREDENTIALS")},
            # The inherited credentials cannot be read.
            {
                "any": [
                    *OTHER_SCOPE,
                    *({"all": [APP_CALL, {"inside": f}]} for f in unreadable_before_call()),
                    *key_unresolved("CORS_SUPPORTS_CREDENTIALS"),
                ]
            },
            {
                "any": [
                    {"all": [explicit_entries], "where": [entry("wild", None)]},
                    {
                        "all": [explicit_entries, call_origins_wild(config=False)],
                        "where": [entry("none", None)],
                    },
                ]
            },
        ]
    }


STARLETTE_TARGETS: Formula = {
    "all": [
        {
            "any": [
                "$APP.add_middleware($CLS, ...)",
                "Middleware($CLS, ...)",
                "$CLS($APP, ...)",
            ]
        }
    ],
    # A pattern, not a regex: Semgrep resolves a module-qualified class, which a regex misses.
    "where": [{"metavariable": "$CLS", "any": ["CORSMiddleware", "$MOD.CORSMiddleware"]}],
}
STARLETTE_WILD: Formula = {
    "any": [
        kw("allow_origins", '"*"'),
        kw("allow_origins", '[..., "*", ...]'),
        kw("allow_origins", '(..., "*", ...)'),
        kw("allow_origin_regex", '".*"'),
    ]
}


def starlette(cred: bool) -> Formula:
    credentials = kw("allow_credentials", "True")
    return {
        "all": [
            STARLETTE_TARGETS,
            STARLETTE_WILD,
            credentials if cred else {"not": credentials},
        ]
    }


def inherits() -> Formula:
    """The call inherits some setting from app.config whose value could admit any origin. Only
    the call's own arguments are read: this decides whether an unresolved configuration matters,
    and it must stay cheap."""
    explicit_wild: Formula = {"any": [kw("origins", w) for w in WILD]}
    origins_maybe_wild: Formula = {
        "any": [explicit_wild, {"all": [APP_CALL, {"not": kw("origins", "$ORIGINS")}]}]
    }
    return {
        "any": [
            # Some scope uses the call-level origins: resources are paths, or an entry sets none.
            {
                "all": [
                    {"not": kw("origins", "$ORIGINS")},
                    {
                        "any": [
                            *(kw("resources", p) for p in PATHS),
                            {"all": [resource_entries(False)], "where": [entry_without_origins()]},
                        ]
                    },
                ]
            },
            {"all": [APP_CALL, {"not": kw("resources", "$RESOURCES")}]},
            {
                "all": [
                    APP_CALL,
                    {"not": kw("supports_credentials", "$CREDENTIALS")},
                    {
                        "any": [
                            {"all": [resource_entries(False)], "where": [entry("wild", None)]},
                            {
                                "all": [resource_entries(False), origins_maybe_wild],
                                "where": [entry("none", None)],
                            },
                            {"all": [path_scopes(False), origins_maybe_wild]},
                        ]
                    },
                ]
            },
        ]
    }


def entry_without_origins() -> dict[str, Any]:
    return {
        "metavariable": "$OPTIONS",
        "all": ["{...}", {"not": '{..., "origins": $ENTRY_ORIGINS, ...}'}],
    }


def review_unresolved() -> Formula:
    """Flask-CORS bindings whose inherited settings come from configuration the file does not
    show, and bindings whose own options are not readable."""
    return {
        "any": [
            {"all": [CALL, SPREAD_CALL]},
            # The app is created elsewhere, so its configuration is not in this file.
            *({"all": [CALL, other, inherits()]} for other in OTHER_SCOPE),
            {
                "all": [
                    CALL,
                    {"any": [{"all": [APP_CALL, {"inside": f}]} for f in unreadable_before_call()]},
                    inherits(),
                ]
            },
            # Options split between the CORS() constructor and init_app().
            {
                "all": [
                    "$EXT.init_app($APP, ...)",
                    {"inside": "$EXT = flask_cors.CORS(...)\n..."},
                    {"not": {"inside": "$EXT = flask_cors.CORS()\n..."}},
                ]
            },
            "flask_cors.CORS(...).init_app($APP, ...)",
            # cross_origin() reads the app configuration at request time.
            {
                "all": [
                    CROSS_ORIGIN,
                    {
                        "any": [
                            {"all": [ANY_CALL, {"not": kw("origins", "$ORIGINS")}]},
                            {
                                "all": [
                                    {"any": [kw("origins", w) for w in WILD]},
                                    {"not": kw("supports_credentials", "$CREDENTIALS")},
                                ]
                            },
                            SPREAD_CALL,
                        ]
                    },
                ]
            },
        ]
    }


def review_rewritten() -> Formula:
    """Flask-CORS bindings that inherit a CORS_* key written more than once, or with a computed
    value."""
    return {
        "any": [
            {
                "all": [
                    CALL,
                    {"not": kw("origins", "$ORIGINS")},
                    {"any": key_unresolved("CORS_ORIGINS")},
                ]
            },
            {
                "all": [
                    CALL,
                    {"not": kw("resources", "$RESOURCES")},
                    {"any": key_unresolved("CORS_RESOURCES")},
                ]
            },
            {
                "all": [
                    CALL,
                    {"not": kw("supports_credentials", "$CREDENTIALS")},
                    {"any": key_unresolved("CORS_SUPPORTS_CREDENTIALS")},
                    inherits(),
                ]
            },
        ]
    }


# ---- a small YAML emitter: block style, single-quoted scalars, literal blocks for newlines ----


def _scalar(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _emit(node: Any, indent: int) -> list[str]:
    pad = " " * indent
    lines: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            lines += _emit_entry(f"{pad}{key}:", value, indent)
    elif isinstance(node, list):
        for item in node:
            lines += _emit_entry(f"{pad}-", item, indent, item=True)
    else:
        raise TypeError(node)
    return lines


def _emit_entry(head: str, value: Any, indent: int, *, item: bool = False) -> list[str]:
    child = indent + 2
    if isinstance(value, str):
        if "\n" in value:
            body = [" " * (child + (2 if item else 0)) + line for line in value.split("\n")]
            return [f"{head} |", *body]
        return [f"{head} {_scalar(value)}"]
    if isinstance(value, dict) and item:
        nested = _emit(value, child)
        first = nested[0][child:]
        return [f"{head} {first}", *nested[1:]]
    return [head, *_emit(value, child)]


def rule(header: str, formula: Formula) -> str:
    body = "\n".join(_emit({"match": formula}, 4))
    return header + body + "\n"


HEADER = """# Generated by scripts/generate_py_cors_rules.py; edit that script, not this file.
#
# Cross-origin resource sharing that admits any origin (FastAPI/Starlette and Flask-CORS).
# Flask-CORS settings are judged per resource with its precedence: resource options override CORS()
# keyword arguments, which override app.config["CORS_*"]. A resource that sets no origins inherits
# them, down to the default, which is any origin. Credentials are judged the same way and decide
# which of the two rules reports the scope. Inherited app.config settings are only trusted when the
# file shows the app being created and every write to its configuration before the call.
rules:
"""

WILDCARD = """  - id: py-cors-wildcard-origin
    languages: [python]
    severity: WARNING
    message: CORS allows requests from any origin.
    metadata:
      assayly:
        id: cors-wildcard-origin
        title: CORS allows any origin
        severity: medium
        status: confirmed
      cwe: [CWE-942]
      owasp: ["A05:2021"]
      remediation: List the trusted origins explicitly instead of "*".
"""

WILDCARD_ENTRY = WILDCARD.replace("id: py-cors-wildcard-origin", "id: py-cors-wildcard-entry")
CREDENTIALED = """  - id: py-cors-credentials-any-origin
    languages: [python]
    severity: ERROR
    message: CORS allows credentialed requests from any origin.
    metadata:
      assayly:
        id: cors-credentials-any-origin
        title: CORS allows credentialed requests from any origin
        severity: high
        status: confirmed
      cwe: [CWE-942]
      owasp: ["A05:2021"]
      remediation: >-
        With credentials enabled, allow only an explicit list of trusted origins; Starlette and
        Flask-CORS reflect the request origin when "*" is combined with credentials.
"""

REVIEW_METADATA = """    metadata:
      assayly:
        id: cors-config-rewritten
        title: CORS configuration needs review
        severity: medium
        status: needs_review
      cwe: [CWE-942]
      owasp: ["A05:2021"]
      remediation: >-
        Confirm the effective origins and credentials. Passing them to CORS() explicitly, or
        setting each CORS option once with a literal value next to Flask(...), makes them
        checkable.
"""
# Two rules with one assayly id: Semgrep's timeout applies per rule, and each half stays cheap.
UNRESOLVED = (
    """  - id: py-cors-config-unresolved
    languages: [python]
    severity: INFO
    message: >-
      Flask-CORS settings that this call inherits cannot be resolved from this file: the app is
      created elsewhere, or its configuration is loaded or changed in a way the rules cannot read
      before CORS().
"""
    + REVIEW_METADATA
)
REWRITTEN = (
    """  - id: py-cors-config-rewritten
    languages: [python]
    severity: INFO
    message: >-
      A CORS setting in app.config that this call inherits is written more than once, or with a
      computed value, before CORS().
"""
    + REVIEW_METADATA
)


def render() -> str:
    return (
        HEADER
        + rule(WILDCARD, {"any": [starlette(False), flask(False)]})
        + rule(WILDCARD_ENTRY, wildcard_entry())
        + rule(CREDENTIALED, {"any": [starlette(True), flask(True)]})
        + rule(UNRESOLVED, review_unresolved())
        + rule(REWRITTEN, review_rewritten())
    )


def main() -> int:
    text = render()
    if "--check" in sys.argv[1:]:
        if OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT} is out of date; run scripts/generate_py_cors_rules.py", file=sys.stderr)
            return 1
        return 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
