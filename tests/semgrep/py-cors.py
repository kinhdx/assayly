# Synthetic fixture for py-cors.yaml.
import flask_cors
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from flask import Flask
from flask_cors import CORS, cross_origin
from flask_cors import CORS as RenamedCors
from flask_sqlalchemy import SQLAlchemy
from starlette.middleware import Middleware
from starlette.middleware import cors as starlette_cors

api = FastAPI()

# ruleid: py-cors-wildcard-origin
api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"])

# ruleid: py-cors-credentials-any-origin
api.add_middleware(CORSMiddleware, allow_credentials=True, allow_origins=["*"])

# ok: py-cors-wildcard-origin
api.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"])

# ruleid: py-cors-credentials-any-origin
api.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com", "*"], allow_credentials=True)

# ok: py-cors-credentials-any-origin
api.add_middleware(
    CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True
)

other = FastAPI(
    # ruleid: py-cors-wildcard-origin
    middleware=[Middleware(CORSMiddleware, allow_origins=["*"])]
)

declarative = FastAPI(
    middleware=[
        # ruleid: py-cors-credentials-any-origin
        Middleware(CORSMiddleware, allow_origin_regex=".*", allow_credentials=True),
        # ruleid: py-cors-wildcard-origin
        Middleware(CORSMiddleware, allow_origin_regex=".*"),
    ]
)

web = Flask(__name__)

# ruleid: py-cors-wildcard-origin
CORS(web)

# ruleid: py-cors-credentials-any-origin
CORS(web, supports_credentials=True)

# ok: py-cors-wildcard-origin
CORS(web, origins=["https://app.example.com"])

# ruleid: py-cors-credentials-any-origin
CORS(web, supports_credentials=True, expose_headers=["X-Request-ID"])

# ruleid: py-cors-wildcard-origin
CORS(web, expose_headers=["X-Request-ID"])

# ok: py-cors-wildcard-origin, py-cors-credentials-any-origin
CORS(web, resources={r"/api/*": {"origins": ["https://app.example.com"]}}, supports_credentials=True)

# ruleid: py-cors-credentials-any-origin
CORS(web, resources={r"/api/*": {"origins": "*"}}, supports_credentials=True)

# ruleid: py-cors-wildcard-origin
CORS(web, resources={r"/public/*": {"origins": ["*"]}})

# ruleid: py-cors-credentials-any-origin
CORS(web, resources=r"/api/*", supports_credentials=True)

# ruleid: py-cors-wildcard-origin
CORS(web, resources=[r"/api/*", r"/public/*"])

# ruleid: py-cors-wildcard-origin
CORS(web, resources={r"/api/*": {"max_age": 600}})

# ruleid: py-cors-credentials-any-origin
CORS(
    web,
    resources={r"/private/*": {"origins": "https://app.example.com"}, r"/public/*": {}},
    supports_credentials=True,
)

# ok: py-cors-wildcard-origin
CORS(web, origins="*", resources={r"/api/*": {"origins": "https://app.example.com"}})

# ruleid: py-cors-credentials-any-origin
CORS(web, origins="*", resources={r"/api/*": {"max_age": 60}}, supports_credentials=True)

resource_options = {"origins": ["https://app.example.com"]}
# ok: py-cors-credentials-any-origin
CORS(web, resources={r"/api/*": {**resource_options}}, supports_credentials=True)

# ruleid: py-cors-wildcard-origin
CORS(web, resources={r"/api/*": {"origins": "*", "supports_credentials": False}}, supports_credentials=True)

# ruleid: py-cors-credentials-any-origin
CORS(web, resources={r"/api/*": {"origins": "*", "supports_credentials": True}})

trusted = {"origins": "https://app.example.com"}
# ok: py-cors-credentials-any-origin
CORS(web, resources={r"/api/*": {"origins": "*", **trusted}}, supports_credentials=True)

resource_kwargs = {"resources": {r"/api/*": {"origins": "https://app.example.com"}}}
# A ** expansion may set any option, so the call needs review.
# ruleid: py-cors-config-unresolved
CORS(web, origins="*", supports_credentials=True, **resource_kwargs)

restricted_resources = {r"/api/*": {"origins": "https://app.example.com"}}
# ok: py-cors-credentials-any-origin
CORS(web, resources={r"/api/*": {"origins": "*"}, **restricted_resources}, supports_credentials=True)

def explicit_resources_override_spread_config():
    configured_resources = {r"/api/*": {"origins": "https://app.example.com"}}
    web.config["CORS_RESOURCES"] = {**configured_resources}
    # ruleid: py-cors-credentials-any-origin
    CORS(web, resources={r"/api/*": {"origins": "*"}}, supports_credentials=True)


def inherited_resources_with_spread():
    configured_resources = {r"/api/*": {"origins": "https://app.example.com"}}
    web.config["CORS_RESOURCES"] = {r"/api/*": {"origins": "*"}, **configured_resources}
    # The app is created outside this function: its configuration is not visible here.
    # ruleid: py-cors-config-rewritten, py-cors-config-unresolved
    CORS(web, supports_credentials=True)


cors_options = {"origins": ["https://app.example.com"]}
# ruleid: py-cors-config-unresolved
CORS(web, supports_credentials=True, **cors_options)

# ruleid: py-cors-credentials-any-origin
CORS(web, origins=["*"], supports_credentials=True)

# ruleid: py-cors-credentials-any-origin
api.add_middleware(CORSMiddleware, allow_origin_regex=".*", allow_credentials=True)


def configured():
    site = Flask(__name__)
    site.config["CORS_ORIGINS"] = ["https://app.example.com"]
    # ok: py-cors-wildcard-origin
    CORS(site)
    # ruleid: py-cors-credentials-any-origin
    CORS(site, origins="*", supports_credentials=True)
    return site


def configured_wildcard():
    site = Flask(__name__)
    site.config["CORS_ORIGINS"] = "*"
    # ruleid: py-cors-wildcard-origin
    CORS(site)
    return site


def updated_wildcard():
    site = Flask(__name__)
    site.config.update(CORS_ORIGINS="*")
    # ruleid: py-cors-credentials-any-origin
    CORS(site, supports_credentials=True)
    return site


def configured_credentials():
    site = Flask(__name__)
    site.config["CORS_SUPPORTS_CREDENTIALS"] = True
    # ruleid: py-cors-credentials-any-origin
    CORS(site)
    return site


def configured_resources():
    site = Flask(__name__)
    site.config["CORS_RESOURCES"] = {r"/api/*": {"origins": "https://app.example.com"}}
    # ok: py-cors-wildcard-origin, py-cors-credentials-any-origin
    CORS(site, supports_credentials=True)
    return site


def configured_wildcard_resources():
    site = Flask(__name__)
    site.config["CORS_RESOURCES"] = {r"/api/*": {"origins": "*"}}
    # ruleid: py-cors-credentials-any-origin
    CORS(site, supports_credentials=True)
    return site


def configured_path_resources():
    site = Flask(__name__)
    site.config["CORS_RESOURCES"] = r"/api/*"
    # ruleid: py-cors-credentials-any-origin
    CORS(site, supports_credentials=True)
    return site


def reassigned_config():
    site = Flask(__name__)
    site.config["CORS_ORIGINS"] = "*"
    site.config["CORS_ORIGINS"] = "https://app.example.com"
    # ruleid: py-cors-config-rewritten
    CORS(site)
    return site


def double_wildcard_config():
    site = Flask(__name__)
    site.config["CORS_ORIGINS"] = "*"
    site.config["CORS_ORIGINS"] = "*"
    # ruleid: py-cors-config-rewritten
    CORS(site, supports_credentials=True)
    return site


def rewritten_credentials():
    site = Flask(__name__)
    site.config["CORS_SUPPORTS_CREDENTIALS"] = True
    site.config.update(CORS_SUPPORTS_CREDENTIALS=False)
    # ruleid: py-cors-config-rewritten
    CORS(site)
    return site


def rewritten_resources():
    site = Flask(__name__)
    site.config["CORS_RESOURCES"] = {r"/api/*": {"origins": "*"}}
    site.config["CORS_RESOURCES"] = {r"/api/*": {"origins": "https://app.example.com"}}
    # ruleid: py-cors-config-rewritten
    CORS(site, supports_credentials=True)
    return site


def overridden_config():
    site = Flask(__name__)
    site.config["CORS_ORIGINS"] = "*"
    # ok: py-cors-wildcard-origin, py-cors-config-rewritten, py-cors-config-unresolved
    CORS(site, origins="https://app.example.com")
    return site


def runtime_resource_credentials(credentials):
    # ok: py-cors-credentials-any-origin, py-cors-wildcard-origin
    CORS(web, resources={r"/api/*": {"origins": "*", "supports_credentials": credentials}}, supports_credentials=True)
    # ok: py-cors-credentials-any-origin, py-cors-wildcard-origin
    CORS(web, resources={r"/api/*": {"origins": "*", "supports_credentials": credentials}})
    # ruleid: py-cors-credentials-any-origin
    CORS(web, resources={r"/api/*": {"origins": "*", "supports_credentials": True}})


def explicit_entry_credentials(credentials):
    # ruleid: py-cors-credentials-any-origin
    CORS(web, supports_credentials=credentials, resources={r"/api/*": {"origins": "*", "supports_credentials": True}})
    # ruleid: py-cors-wildcard-origin
    CORS(web, supports_credentials=credentials, resources={r"/api/*": {"origins": "*", "supports_credentials": False}})
    # ruleid: py-cors-credentials-any-origin
    CORS(web, origins="*", supports_credentials=credentials, resources={r"/api/*": {"supports_credentials": True}})


def mapping_update_origins():
    trusted = Flask(__name__)
    trusted.config.update({"CORS_ORIGINS": "https://trusted.example"})
    # ok: py-cors-credentials-any-origin
    CORS(trusted, supports_credentials=True)


def mapping_update_wildcard():
    open_app = Flask(__name__)
    open_app.config.update({"CORS_ORIGINS": "*", "CORS_SUPPORTS_CREDENTIALS": True})
    # ruleid: py-cors-credentials-any-origin
    CORS(open_app)


def mapping_update_rewritten():
    twice = Flask(__name__)
    twice.config["CORS_ORIGINS"] = "https://trusted.example"
    twice.config.update({"CORS_ORIGINS": "*"})
    # ruleid: py-cors-config-rewritten
    CORS(twice)


def mapping_update_keyword_override():
    # The keyword argument overrides the mapping entry in the same update() call.
    overridden = Flask(__name__)
    overridden.config.update({"CORS_ORIGINS": "*"}, CORS_ORIGINS="https://trusted.example")
    # ok: py-cors-credentials-any-origin
    # ruleid: py-cors-config-rewritten
    CORS(overridden, supports_credentials=True)


def expanded_mapping_update():
    restricted = {"CORS_ORIGINS": "https://trusted.example"}
    spread = Flask(__name__)
    spread.config.update({"CORS_ORIGINS": "*"}, **restricted)
    # ruleid: py-cors-config-unresolved
    CORS(spread, supports_credentials=True)


def expanded_dict_update():
    restricted = {"CORS_ORIGINS": "https://trusted.example"}
    merged = Flask(__name__)
    merged.config.update({"CORS_ORIGINS": "*", **restricted})
    # ruleid: py-cors-config-unresolved
    CORS(merged, supports_credentials=True)


def explicit_options_after_expanded_update(settings):
    explicit = Flask(__name__)
    explicit.config.update(**settings)
    # Every entry sets its own origins and credentials: nothing is inherited.
    # ruleid: py-cors-credentials-any-origin
    CORS(explicit, resources={r"/api/*": {"origins": "*", "supports_credentials": True}})
    # Without resources=, CORS_RESOURCES (possibly set by the expansion) applies: unresolved.
    # ruleid: py-cors-config-unresolved
    CORS(explicit, origins="*", supports_credentials=True)
    # ruleid: py-cors-config-unresolved
    CORS(explicit, origins="*")


def runtime_config_credentials(credentials):
    runtime = Flask(__name__)
    runtime.config["CORS_SUPPORTS_CREDENTIALS"] = credentials
    # ruleid: py-cors-config-rewritten
    CORS(runtime)


def disabled_config_credentials():
    disabled = Flask(__name__)
    disabled.config["CORS_SUPPORTS_CREDENTIALS"] = False
    # ruleid: py-cors-wildcard-origin
    CORS(disabled)


def nonliteral_update():
    settings = {"CORS_ORIGINS": "https://trusted.example"}
    loaded = Flask(__name__)
    loaded.config.update(settings)
    # ruleid: py-cors-config-unresolved
    CORS(loaded, supports_credentials=True)


def loaded_from_object():
    configured_app = Flask(__name__)
    configured_app.config.from_object("app.settings")
    # ruleid: py-cors-config-unresolved
    CORS(configured_app, supports_credentials=True)
    # ruleid: py-cors-credentials-any-origin
    CORS(configured_app, resources={r"/api/*": {"origins": "*", "supports_credentials": True}})



def literal_update_before_nonliteral_update(settings):
    first = Flask(__name__)
    first.config.update({"DEBUG": False})
    first.config.update(settings)
    # ruleid: py-cors-config-unresolved
    CORS(first)
    second = Flask(__name__)
    second.config.update(settings)
    second.config.update({"DEBUG": False})
    # ruleid: py-cors-config-unresolved
    CORS(second)
    third = Flask(__name__)
    third.config.update({"CORS_SUPPORTS_CREDENTIALS": True})
    third.config.update(settings)
    # ruleid: py-cors-config-unresolved
    CORS(third)


def mapping_update_with_keywords():
    mixed = Flask(__name__)
    mixed.config.update({"CORS_ORIGINS": "https://trusted.example"}, DEBUG=True)
    # ok: py-cors-wildcard-origin
    CORS(mixed)


def config_written_in_blocks(production, pairs):
    in_with = Flask(__name__)
    with in_with.app_context():
        in_with.config["CORS_ORIGINS"] = ["https://trusted.example"]
    # ruleid: py-cors-config-unresolved
    CORS(in_with)
    in_if = Flask(__name__)
    if production:
        in_if.config["CORS_SUPPORTS_CREDENTIALS"] = True
    # ruleid: py-cors-config-unresolved
    CORS(in_if)
    in_try = Flask(__name__)
    try:
        in_try.config.from_object("app.settings")
    except ImportError:
        pass
    # ruleid: py-cors-config-unresolved
    CORS(in_try)
    in_for = Flask(__name__)
    for key, value in pairs:
        in_for.config[key] = value
    # ruleid: py-cors-config-unresolved
    CORS(in_for)


def config_and_call_in_one_block(production):
    branch = Flask(__name__)
    if production:
        branch.config["CORS_ORIGINS"] = "*"
        # Writes inside the same block are not followed: the call needs review.
        # ruleid: py-cors-config-unresolved
        CORS(branch)


def other_config_sources():
    defaults = Flask(__name__)
    defaults.config.setdefault("CORS_ORIGINS", ["https://trusted.example"])
    # ruleid: py-cors-config-unresolved
    CORS(defaults)
    merged = Flask(__name__)
    merged.config |= {"CORS_ORIGINS": ["https://trusted.example"]}
    # ruleid: py-cors-config-unresolved
    CORS(merged)
    aliased = Flask(__name__)
    settings = aliased.config
    settings["CORS_ORIGINS"] = ["https://trusted.example"]
    # ruleid: py-cors-config-unresolved
    CORS(aliased)
    legacy = Flask(__name__)
    legacy.config.from_json("settings.json")
    # ruleid: py-cors-config-unresolved
    CORS(legacy)


def computed_config_values(origins, credentials):
    env_origins = Flask(__name__)
    env_origins.config["CORS_ORIGINS"] = origins
    # ruleid: py-cors-config-rewritten
    CORS(env_origins)
    env_credentials = Flask(__name__)
    env_credentials.config["CORS_SUPPORTS_CREDENTIALS"] = credentials == "1"
    # ruleid: py-cors-config-rewritten
    CORS(env_credentials, origins="*")
    env_resources = Flask(__name__)
    env_resources.config["CORS_RESOURCES"] = origins
    # ruleid: py-cors-config-rewritten
    CORS(env_resources, origins="https://trusted.example")


def other_app_config():
    first = Flask(__name__)
    second = Flask(__name__)
    first.config["CORS_ORIGINS"] = ["https://trusted.example"]
    # ruleid: py-cors-wildcard-origin
    CORS(second)


def none_origins_config():
    unset = Flask(__name__)
    unset.config["CORS_ORIGINS"] = None
    # ruleid: py-cors-wildcard-origin
    CORS(unset)


def wildcard_spellings():
    spelled = Flask(__name__)
    # ruleid: py-cors-wildcard-origin
    CORS(spelled, origins=".*")
    # ruleid: py-cors-wildcard-origin
    CORS(spelled, origins=["https://trusted.example", r".*"])
    # ruleid: py-cors-wildcard-origin
    CORS(spelled, origins=("*",))
    # ruleid: py-cors-wildcard-origin
    CORS(spelled, origins={"*"})
    # ruleid: py-cors-wildcard-origin
    CORS(spelled, resources=("/api/*",))
    # ok: py-cors-wildcard-origin
    CORS(spelled, origins=("https://trusted.example",))


def binding_forms():
    bound = Flask(__name__)
    # ruleid: py-cors-wildcard-origin
    CORS(app=bound)
    # ruleid: py-cors-credentials-any-origin
    CORS(supports_credentials=True, app=bound)
    # ruleid: py-cors-wildcard-origin
    flask_cors.CORS(bound, origins="*")
    # ruleid: py-cors-wildcard-origin
    RenamedCors(bound, origins="*")


extension = CORS()
configured_extension = CORS(supports_credentials=True)


def factory_with_extension():
    created = Flask(__name__)
    # ruleid: py-cors-credentials-any-origin
    extension.init_app(created, supports_credentials=True)
    # ruleid: py-cors-config-unresolved
    configured_extension.init_app(created)
    # ruleid: py-cors-config-unresolved
    CORS(origins="*", supports_credentials=True).init_app(created)


def register_extensions(app):
    # The app comes from the caller, which may have configured it.
    # ruleid: py-cors-config-unresolved
    CORS(app)
    # ok: py-cors-config-rewritten, py-cors-config-unresolved
    CORS(app, origins="https://trusted.example", resources=r"/api/*")
    # ruleid: py-cors-credentials-any-origin
    CORS(app, origins="*", supports_credentials=True, resources=r"/api/*")


def credentials_with_send_wildcard():
    starred = Flask(__name__)
    # Flask-CORS refuses this combination at startup.
    # ok: py-cors-credentials-any-origin
    CORS(starred, origins="*", supports_credentials=True, send_wildcard=True)


# ruleid: py-cors-wildcard-origin
@cross_origin(origins="*", supports_credentials=False)
def open_view():
    return ""


# ruleid: py-cors-credentials-any-origin
@cross_origin(origins=["*"], supports_credentials=True)
def credentialed_view():
    return ""


# ruleid: py-cors-config-unresolved
@cross_origin()
def default_view():
    return ""


# ok: py-cors-config-rewritten, py-cors-config-unresolved
@cross_origin(origins=["https://trusted.example"])
def trusted_view():
    return ""


# ruleid: py-cors-wildcard-origin
api.add_middleware(CORSMiddleware, allow_origins="*")
# ruleid: py-cors-credentials-any-origin
api.add_middleware(CORSMiddleware, allow_origins="*", allow_credentials=True)
# ruleid: py-cors-wildcard-origin
api.add_middleware(CORSMiddleware, allow_origins=("*",))
# ruleid: py-cors-wildcard-origin
asgi = CORSMiddleware(api, allow_origins=["*"])
# ruleid: py-cors-credentials-any-origin
credentialed_asgi = CORSMiddleware(api, allow_origins=["*"], allow_credentials=True)
# ruleid: py-cors-wildcard-origin
api.add_middleware(starlette_cors.CORSMiddleware, allow_origins=["*"])
# ok: py-cors-wildcard-origin
api.add_middleware(starlette_cors.CORSMiddleware, allow_origins=["https://trusted.example"])


def blocks_that_mention_other_calls(production, db, settings):
    with_init = Flask(__name__)
    if production:
        with_init.config["CORS_ORIGINS"] = ["https://trusted.example"]
        db.init_app(with_init)
    # ruleid: py-cors-config-unresolved
    CORS(with_init)
    with_comment = Flask(__name__)
    try:
        with_comment.config.from_object(settings)  # loaded before CORS(app)
    except ImportError:
        pass
    # ruleid: py-cors-config-unresolved
    CORS(with_comment)


def configuration_handed_off(load, make_config):
    handed = Flask(__name__)
    load(handed.config)
    # ruleid: py-cors-config-unresolved
    CORS(handed)
    replaced = Flask(__name__)
    replaced.config = make_config()
    # ruleid: py-cors-config-unresolved
    CORS(replaced)
    extended = Flask(__name__)
    extended.config["CORS_ORIGINS"] += ["https://other.example"]
    # ruleid: py-cors-config-unresolved
    CORS(extended)
    removed = Flask(__name__)
    del removed.config["CORS_ORIGINS"]
    # ruleid: py-cors-config-unresolved
    CORS(removed)


module_app = Flask(__name__)


def cors_for_module_app():
    # The app is created at module level, where configuration may follow this definition.
    # ruleid: py-cors-config-unresolved
    CORS(module_app)


module_app.config.from_object("app.settings")


def block_comment_mentions_flask(production):
    commented = Flask(__name__)
    if production:
        # settings for the main Flask() app
        commented.config["CORS_ORIGINS"] = ["https://trusted.example"]
    # ruleid: py-cors-config-unresolved
    CORS(commented)


def call_in_nested_function(settings):
    outer = Flask(__name__)

    def install():
        # ruleid: py-cors-config-unresolved
        CORS(outer)

    outer.config.from_object(settings)
    install()


def literal_shapes():
    nested_star = Flask(__name__)
    nested_star.config["CORS_ORIGINS"] = [("https://trusted.example", "*")]
    # ok: py-cors-wildcard-origin
    CORS(nested_star)
    parenthesised = Flask(__name__)
    parenthesised.config["CORS_RESOURCES"] = ({r"/api/*": {"origins": "https://trusted.example"}})
    # ok: py-cors-wildcard-origin
    CORS(parenthesised)
    listed = Flask(__name__)
    listed.config["CORS_ORIGINS"] = ["https://trusted.example", "*"]
    # ruleid: py-cors-wildcard-origin
    CORS(listed)
    path_list = Flask(__name__)
    path_list.config["CORS_RESOURCES"] = [r"/api/*"]
    # ruleid: py-cors-wildcard-origin
    CORS(path_list)


def block_creates_another_app(production):
    main = Flask(__name__)
    if production:
        admin = Flask("admin")
        main.config["CORS_ORIGINS"] = ["https://trusted.example"]
    # ruleid: py-cors-config-unresolved
    CORS(main)
    return admin


def call_in_lambda(settings):
    deferred = Flask(__name__)
    # ruleid: py-cors-config-unresolved
    install = lambda: CORS(deferred)  # noqa: E731
    deferred.config.from_object(settings)
    install()


def raw_string_wildcard():
    raw = Flask(__name__)
    raw.config["CORS_ORIGINS"] = r".*"
    # ruleid: py-cors-wildcard-origin
    CORS(raw)


def configured_by_helpers(configure, settings_module, db):
    helped = Flask(__name__)
    configure(helped)
    # ruleid: py-cors-config-unresolved
    CORS(helped)
    qualified = Flask(__name__)
    settings_module.apply(qualified)
    # ruleid: py-cors-config-unresolved
    CORS(qualified)
    extended = Flask(__name__)
    db.init_app(extended)
    SQLAlchemy(extended)
    # Known extensions do not change CORS settings.
    # ruleid: py-cors-wildcard-origin
    CORS(extended)


def explicit_entries_unknown_credentials(app):
    # The entry admits any origin whatever credentials the caller configured.
    # ruleid: py-cors-wildcard-entry, py-cors-config-unresolved
    CORS(app, resources={r"/public/*": {"origins": "*"}})
    # ruleid: py-cors-wildcard-entry, py-cors-config-unresolved
    CORS(app, origins="*", resources={r"/public/*": {"max_age": 60}})
    # ok: py-cors-wildcard-origin, py-cors-wildcard-entry
    CORS(app, resources={r"/public/*": {"origins": "https://trusted.example"}})


def helpers_in_blocks_and_keywords(production, configure, admin_routes):
    conditional = Flask(__name__)
    if production:
        configure(conditional)
    # ruleid: py-cors-config-unresolved
    CORS(conditional)
    keyword = Flask(__name__)
    configure(app=keyword)
    # ruleid: py-cors-config-unresolved
    CORS(keyword)
    both = Flask(__name__)
    if production:
        admin = Flask("admin")
        CORS(admin, resources=admin_routes)
        both.config["CORS_ORIGINS"] = ["https://trusted.example"]
    # ruleid: py-cors-config-unresolved
    CORS(both)


def wildcard_entry_with_send_wildcard(app):
    # flask-cors refuses send_wildcard together with credentials, which the caller may enable.
    # ruleid: py-cors-config-unresolved
    CORS(app, resources={r"/public/*": {"origins": "*"}}, send_wildcard=True)


def send_wildcard_per_resource():
    sw = Flask(__name__)
    # The entry turns send_wildcard off and enables credentials: the origin is reflected.
    # ruleid: py-cors-credentials-any-origin
    CORS(sw, send_wildcard=True, resources={r"/a/*": {"origins": "*", "supports_credentials": True, "send_wildcard": False}})
    # flask-cors refuses these at startup.
    # ok: py-cors-credentials-any-origin
    CORS(sw, send_wildcard=True, resources={r"/a/*": {"origins": "*", "supports_credentials": True}})
    # ok: py-cors-credentials-any-origin, py-cors-wildcard-origin
    CORS(sw, send_wildcard=True, supports_credentials=True, resources={r"/a/*": {"origins": "*", "send_wildcard": False}})


def empty_resources():
    # flask-cors applies no CORS for empty resources (checked with flask-cors 6.0.5).
    nothing = Flask(__name__)
    # ok: py-cors-credentials-any-origin
    CORS(nothing, resources=[], origins="*", supports_credentials=True)
    # ok: py-cors-credentials-any-origin
    CORS(nothing, resources=("",), origins="*", supports_credentials=True)
    configured_nothing = Flask(__name__)
    configured_nothing.config["CORS_RESOURCES"] = []
    # ok: py-cors-wildcard-origin
    CORS(configured_nothing)
    one_path = Flask(__name__)
    one_path.config["CORS_RESOURCES"] = ["", r"/api/*"]
    # ruleid: py-cors-wildcard-origin
    CORS(one_path)


def configured_send_wildcard():
    refused = Flask(__name__)
    refused.config["CORS_SEND_WILDCARD"] = True
    # flask-cors refuses send_wildcard together with credentials at startup.
    # ok: py-cors-credentials-any-origin
    CORS(refused, resources=r"/api/*", origins="*", supports_credentials=True)
    other = Flask(__name__)
    refused.config["CORS_SEND_WILDCARD"] = True
    # ruleid: py-cors-credentials-any-origin
    CORS(other, resources=r"/api/*", origins="*", supports_credentials=True)


def runtime_send_wildcard(send):
    unknown = Flask(__name__)
    # flask-cors refuses this at startup when send is true.
    # ok: py-cors-credentials-any-origin
    CORS(unknown, resources=r"/api/*", origins="*", supports_credentials=True, send_wildcard=send)
    # ruleid: py-cors-credentials-any-origin
    CORS(unknown, resources=r"/api/*", origins="*", supports_credentials=True, send_wildcard=False)
