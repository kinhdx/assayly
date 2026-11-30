# Synthetic fixture for py-missing-controls.yaml.
from typing import Annotated
from unittest import mock

from fastapi import APIRouter, Depends, FastAPI
from flask import Blueprint, Flask, request
from flask_login import login_required

api = FastAPI()
private = APIRouter(dependencies=[Depends(require_user)])
web = Flask(__name__)
bp = Blueprint("forms", __name__)
csrf = CSRFProtect()


# ruleid: py-missing-rate-limit, py-missing-authorization
@api.post("/auth/login")
async def login(body: dict) -> dict:
    return {}


# ruleid: py-missing-authorization
@api.delete("/items/{item_id}")
def delete_item(item_id: int, db=Depends(get_db)) -> None:
    return None


# ruleid: py-missing-authorization
@api.put("/items/{item_id}")
def update_item(item_id: int) -> None:
    # TODO: add login_required / current_user before release
    return None


# ruleid: py-missing-authorization
@api.post("/items")
def create_item() -> None:
    """TODO: add login_required and current_user.id checks before deployment."""
    return None


# ok: py-missing-authorization
@api.delete("/admin/items/{item_id}")
def delete_item_admin(item_id: int, user=Depends(get_current_user)) -> None:
    return None


# ok: py-missing-authorization
@private.delete("/me")
def delete_me() -> None:
    return None


# ruleid: py-missing-csrf-protection, py-missing-authorization
@web.route("/password/reset", methods=["POST"])
@limiter.limit("5 per minute")
def reset_password():
    return ""


# ok: py-missing-authorization
@api.post("/reports", dependencies=[Depends(require_admin)])
def create_report() -> None:
    return None


# ruleid: py-missing-authorization
@api.post("/exports", dependencies=[Depends(get_db)])
def create_export() -> None:
    return None


# ruleid: py-missing-authorization
@api.delete("/records/{record_id}")
def delete_record(record_id: int, db=Depends(get_db_session)) -> None:
    db.delete(record_id)
    db.commit()


db_router = APIRouter(dependencies=[Depends(get_session)])


# ruleid: py-missing-authorization
@db_router.delete("/records/{record_id}")
def delete_router_record(record_id: int) -> None:
    return None


# ok: py-missing-authorization, py-missing-rate-limit
@api.get("/items")
def list_items() -> list:
    return []


# ruleid: py-missing-csrf-protection, py-missing-authorization
@web.route("/profile", methods=["GET", "POST"])
def profile():
    return request.form.get("name", "")


# ruleid: py-missing-csrf-protection
@web.route("/settings", methods=["POST"])
@login_required
def settings():
    return ""


# ruleid: py-missing-csrf-protection, py-missing-authorization
@bp.route("/contact", methods=["POST"])
def contact():
    return ""


# ruleid: py-missing-csrf-protection, py-missing-authorization
@web.route("/feedback", methods=["POST"])
async def feedback():
    return ""


# ruleid: py-missing-authorization, py-csrf-exempt-route
@web.route("/webhook", methods=["POST"])
@csrf.exempt
def webhook():
    return ""


# ruleid: py-missing-csrf-protection
@web.post("/preferences")
@login_required
def preferences():
    return ""


# ruleid: py-missing-authorization, py-csrf-exempt-route
@bp.post("/hook")
@csrf.exempt
def hook():
    return ""


# ok: py-missing-csrf-protection, py-csrf-exempt-route
@web.route("/about")
def about():
    return "about"


def protected_app():
    site = Flask(__name__)
    CSRFProtect(site)
    # ok: py-missing-csrf-protection
    @site.route("/comment", methods=["POST"])
    @login_required
    def comment():
        return ""

    lazy = CSRFProtect()
    other = Flask(__name__)
    db.init_app(other)
    # ruleid: py-missing-csrf-protection
    @other.route("/note", methods=["POST"])
    @login_required
    def note():
        return ""

    # ruleid: py-csrf-disabled
    other.config["WTF_CSRF_ENABLED"] = False
    # ok: py-csrf-disabled
    other.config["WTF_CSRF_ENABLED"] = True
    return site, lazy


def limited_apps():
    shop = Flask(__name__)
    limiter = Limiter(get_remote_address, app=shop, default_limits=["5 per minute"])
    CSRFProtect(shop)
    # ok: py-missing-rate-limit
    @shop.route("/login", methods=["POST"])
    @login_required
    def shop_login():
        return ""

    blog = Flask(__name__)
    unused = Limiter(get_remote_address, default_limits=["5 per minute"])
    CSRFProtect(blog)
    # ruleid: py-missing-rate-limit
    @blog.route("/login", methods=["POST"])
    @login_required
    def blog_login():
        return ""

    # ruleid: py-rate-limit-exempt-route
    @shop.route("/token", methods=["POST"])
    @limiter.exempt
    @login_required
    def shop_token():
        return ""

    # ok: py-rate-limit-exempt-route
    @shop.route("/health")
    @limiter.exempt
    def health():
        return ""

    return shop, blog, limiter, unused


# ok: py-missing-authorization
@mock.patch("module.thing")
def test_helper(thing):
    return thing


CurrentUser = Annotated[dict, Depends(get_current_user)]


# ok: py-missing-authorization
@api.post("/items-with-alias")
def create_with_alias(current_user: CurrentUser, item: dict):
    return item


# ok: py-missing-authorization
@api.post("/items-with-dep")
def create_with_dep(session: SessionDep, user: UserDep):
    return session


# ruleid: py-missing-authorization
@api.post("/items-with-session")
def create_with_session(session: SessionDep, item: dict):
    return item


# ruleid: py-missing-csrf-protection
@web.route("/basic-records", methods=["POST"])
@auth.login_required
def basic_records():
    return ""


# ok: py-missing-rate-limit
@api.post("/authors")
def create_author(user=Depends(require_user)):
    return user


# ruleid: py-missing-authorization
@api.post("/logged")
def logged(item: dict):
    print("Depends(get_current_user) is disabled")
    return item


# ok: py-missing-authorization
@api.post("/with-default")
def with_default(label: str = "x", user=Depends(require_user)):
    return user
