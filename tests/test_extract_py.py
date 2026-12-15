import ast
import pathlib
import shutil
import tempfile
import textwrap
import unittest

from tests.helpers import temp_dir, write_tree

from permiscope.config import Config
from permiscope.extract_py import extract_py
from permiscope.files import FileSet


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="psc-py-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def extract(self, files, config=None):
        write_tree(self.tmp, {k: textwrap.dedent(v) for k, v in files.items()})
        cfg = config or Config()
        res = extract_py(FileSet.from_directory(self.tmp, cfg), cfg)
        return {e.id: e for e in res.entrypoints}, res


FASTAPI_DEPS = """
from fastapi import Depends, HTTPException
def get_current_user(token: str = Depends(oauth2_scheme)):
    if not token:
        raise HTTPException(status_code=401)
    return decode(token)
def require_admin(user = Depends(get_current_user)):
    if user.role != "admin":
        raise HTTPException(status_code=403)
    return user
"""


class FastAPI(_Base):
    def test_depends_current_user_enforced_and_identity_var(self):
        eps, _ = self.extract(
            {
                "app/deps.py": FASTAPI_DEPS,
                "app/main.py": """
                from fastapi import FastAPI, Depends
                from app.deps import get_current_user
                app = FastAPI()
                @app.get("/invoices/{invoice_id}")
                def get_invoice(invoice_id: int, user = Depends(get_current_user), db = Depends(get_db)):
                    return db.query(Invoice).filter(Invoice.id == invoice_id, Invoice.owner_id == user.id).first()
                @app.get("/open")
                def open_ep():
                    return {}
                """,
            }
        )
        ep = eps["GET /invoices/{invoice_id}"]
        self.assertEqual(("enforced", "scoped-query"), (ep.authn, ep.authz))
        self.assertEqual(["invoice_id"], ep.id_params)
        self.assertEqual("none", eps["GET /open"].authn)

    def test_dependency_that_decodes_a_jwt_and_dict_role_claims(self):
        eps, _ = self.extract({"app/main.py": """
            import jwt
            from fastapi import Depends, FastAPI, Header, HTTPException
            app = FastAPI()
            def get_claims(authorization: str = Header(...)) -> dict:
                return jwt.decode(authorization[7:], KEY, algorithms=["HS256"], audience="api")
            @app.delete("/projects/{project_id}")
            def delete_project(project_id: int, claims: dict = Depends(get_claims)):
                if "admin" not in claims["roles"]:
                    raise HTTPException(status_code=403)
                db.query(Project).filter(Project.id == project_id).delete()
            """})
        ep = eps["DELETE /projects/{project_id}"]
        self.assertEqual(("enforced", "role"), (ep.authn, ep.authz))

    def test_include_router_dependencies_cross_file(self):
        eps, _ = self.extract(
            {
                "app/deps.py": FASTAPI_DEPS,
                "app/routers/notes.py": """
                from fastapi import APIRouter
                router = APIRouter(prefix="/notes")
                @router.delete("/{note_id}")
                def delete_note(note_id: int, db = Depends(get_db)):
                    db.query(Note).filter(Note.id == note_id).delete()
                """,
                "app/main.py": """
                from fastapi import FastAPI, Depends
                from app.routers import notes
                from app.deps import require_admin
                app = FastAPI()
                app.include_router(notes.router, prefix="/api", dependencies=[Depends(require_admin)])
                """,
            }
        )
        ep = eps["DELETE /api/notes/{note_id}"]
        self.assertEqual(("enforced", "role"), (ep.authn, ep.authz))
        self.assertEqual("app/routers/notes.py", ep.file)
        self.assertIn("state-changing", ep.tags)

    def test_get_by_id_unscoped_dataop(self):
        eps, _ = self.extract(
            {
                "app/main.py": """
                from fastapi import FastAPI, Depends
                app = FastAPI()
                @app.get("/records/{record_id}")
                def get_record(record_id: int, current_user: User = Depends(get_current_user), db = Depends(get_db)):
                    record = db.get(Record, record_id)
                    return record
                """
            }
        )
        ep = eps["GET /records/{record_id}"]
        self.assertEqual("enforced", ep.authn)
        self.assertTrue(ep.data_ops[0].by_id)
        self.assertFalse(ep.data_ops[0].scoped)
        self.assertEqual("none", ep.authz)

    def test_filter_owner_scoped(self):
        eps, _ = self.extract(
            {
                "app/main.py": """
                from fastapi import FastAPI, Depends
                from typing import Annotated
                app = FastAPI()
                CurrentUser = Annotated[User, Depends(get_current_user)]
                @app.get("/invoices/{invoice_id}")
                async def get_invoice(invoice_id: int, user: CurrentUser, db: Session = Depends(get_db)):
                    return db.scalar(select(Invoice).where(Invoice.id == invoice_id, Invoice.owner_id == user.id))
                """
            }
        )
        ep = eps["GET /invoices/{invoice_id}"]
        self.assertEqual("enforced", ep.authn)
        self.assertTrue(ep.data_ops[0].scoped)

    def test_response_model_recorded(self):
        eps, _ = self.extract(
            {
                "app/main.py": """
                from fastapi import FastAPI, Depends
                app = FastAPI()
                @app.get("/me")
                def me(current_user = Depends(get_current_user)):
                    return current_user
                @app.get("/me2", response_model=UserOut)
                def me2(current_user = Depends(get_current_user)):
                    return current_user
                """
            }
        )
        self.assertIn("returns-identity-object", eps["GET /me"].tags)
        self.assertNotIn("returns-identity-object", eps["GET /me2"].tags)


def authn_of(files):
    """Authentication per path, extracted from a directory of its own."""
    tmp = write_tree(temp_dir("psc-py-"), {k: textwrap.dedent(v) for k, v in files.items()})
    eps = extract_py(FileSet.from_directory(tmp, Config()), Config()).entrypoints
    return {e.path: e.authn for e in eps}


class SourceSegments(unittest.TestCase):
    def test_a_node_is_its_source(self):
        source = "x = f(1,\n  'é', [2,\n 3])\ny = 'ü' + g('ö')\n@d('ß')\ndef h(a: 'é' = 1) -> None:\n\treturn a if a else 'é'\nz = 1"
        tmp = write_tree(temp_dir("psc-py-"), {"a.py": source})
        mod = extract_py(FileSet.from_directory(tmp, Config()), Config()).modules["a.py"]
        nodes = [n for n in ast.walk(mod.tree) if isinstance(n, (ast.expr, ast.stmt))]
        self.assertGreater(len(nodes), 25)
        for node in nodes:
            self.assertEqual(ast.get_source_segment(source, node), mod.seg(node))
        self.assertEqual("", mod.seg(mod.tree))


class Dependencies(unittest.TestCase):
    """A dependency counts for what its definition does, wherever it was written down."""

    def authn(self, deps, parameter="", extra=None, decorator=""):
        main = f"{deps}\napp = FastAPI()\n@app.delete('/x/{{id}}'{decorator})\ndef remove(id: int{parameter}):\n    db.query(User).filter(User.id == id).delete()\n"
        return authn_of({"main.py": "from typing import Annotated\nfrom fastapi import *\n" + main, **(extra or {})})["/x/{id}"]

    def test_resources_are_not_authentication(self):
        session = "def get_session():\n    with Session(engine) as session:\n        yield session\n"
        self.assertEqual("none", self.authn(session, ", s: Session = Depends(get_session)"))
        self.assertEqual("none", self.authn(session + "SessionDep = Annotated[Session, Depends(get_session)]\n", ", s: SessionDep"))
        for name in ("get_db", "get_auth_service", "get_policy_settings", "get_tenant_id_from_header", "cancel_token", "get_admin_repo", "tenant_header",
                     "get_user_conn", "SessionLocal"):
            with self.subTest(name=name):
                self.assertEqual("none", self.authn("", f", d=Depends({name})"))

    def test_definitions_that_reject(self):
        for deps, parameter in (
                ("def guard(x: str = Header()):\n    claims = jwt.decode(x, KEY, algorithms=['HS256'])\n    if not claims:\n        raise HTTPException(401)\n", ", c=Depends(guard)"),
                ("class Gate:\n    def __call__(self, user=Depends(get_current_user)):\n        if user is None:\n            raise HTTPException(401)\ngate = Gate()\n", ", c=Depends(gate)"),
                ("class Svc:\n    def guard(self, token: str = Depends(OAuth2PasswordBearer(tokenUrl='t'))):\n        return decode(token)\nsvc = Svc()\n", ", c=Depends(svc.guard)"),
                ("bearer = HTTPBearer()\n", ", c=Security(bearer)"), ("", ", c=Depends(HTTPBearer())"), ("", ", u=Depends(get_current_user)"),
                ("def get_current_user(): ...\n", ", u=Depends(get_current_user)"),
                ("CurrentUser = Annotated[User, Depends(get_current_user)]\n", ", u: CurrentUser")):
            with self.subTest(deps=deps, parameter=parameter):
                self.assertEqual("enforced", self.authn(deps, parameter))

    def test_definitions_that_do_not_reject(self):
        never = "def get_current_user(token: str = Header()):\n    return {'token': token}\n"
        self.assertEqual("none", self.authn(never, ", u=Depends(get_current_user)"))
        upstream = "def get_current_user(request: Request):\n    return request.state.user\n"
        self.assertEqual("unknown", self.authn(upstream, ", u=Depends(get_current_user)"))
        off = "bearer = HTTPBearer(auto_error=False)\n"
        for parameter in (", c=Security(bearer)", ", c=Depends(HTTPBearer(auto_error=False))", ", u=Depends(get_current_user_optional)",
                          ", u=Depends(get_current_user_or_none)"):
            with self.subTest(parameter=parameter):
                self.assertEqual("public", self.authn(off, parameter))

    def test_what_cannot_be_resolved_is_unknown(self):
        for parameter in (", c=Depends(svc.guard)", ", c=Depends(access_dependency)"):
            with self.subTest(parameter=parameter):
                self.assertEqual("unknown", self.authn("", parameter))
        middleware = "app = FastAPI()\n@app.middleware('http')\nasync def check(request, call_next):\n    if not verify_token(request.headers.get('authorization')):\n        return JSONResponse({}, status_code=401)\n    return await call_next(request)\n"
        route = "@app.delete('/x/{id}')\ndef remove(id: int):\n    db.query(User).filter(User.id == id).delete()\n"
        self.assertEqual("unknown", authn_of({"main.py": "from fastapi import *\n" + middleware + route})["/x/{id}"])

    def test_dependencies_are_resolved_where_they_are_written(self):
        guard = "from fastapi import Header, HTTPException\ndef guard(x: str = Header()):\n    if not jwt.decode(x, KEY, algorithms=['HS256']):\n        raise HTTPException(401)\n"
        users = "from fastapi import APIRouter\nrouter = APIRouter()\n@router.delete('/users/{id}')\ndef remove(id: int):\n    db.query(User).filter(User.id == id).delete()\n"
        main = "from fastapi import FastAPI, Depends\nfrom users import router\nfrom security import guard\napp = FastAPI()\n"
        for include in ("app.include_router(router, dependencies=[Depends(guard)])\n", "LOCKED = [Depends(guard)]\napp.include_router(router, dependencies=LOCKED)\n",
                        "app.include_router(router, dependencies=[Depends(guard)] + OTHER)\n"):
            with self.subTest(include=include):
                self.assertEqual("enforced", authn_of({"security.py": guard, "users.py": users, "main.py": main + include})["/users/{id}"])
        deps = "from typing import Annotated\nfrom fastapi import Depends\nfrom security import guard\nCaller = Annotated[dict, Depends(guard)]\n"
        route = "from fastapi import FastAPI\nimport deps\napp = FastAPI()\n@app.delete('/users/{id}')\ndef remove(id: int, caller: deps.Caller):\n    pass\n"
        self.assertEqual("enforced", authn_of({"security.py": guard, "deps.py": deps, "main.py": route})["/users/{id}"])

    def test_routers_through_a_package_and_in_two_apps(self):
        users = "from fastapi import APIRouter\nrouter = APIRouter()\n@router.delete('/{name}/{{id}}')\ndef remove(id: int):\n    pass\n"
        files = {"api/__init__.py": "from .router import api_router\n", "api/users.py": users.format(name="users"),
                 "api/router.py": "from fastapi import APIRouter, Depends\nfrom . import users\napi_router = APIRouter(dependencies=[Depends(get_current_user)])\napi_router.include_router(users.router, prefix='/admin')\n",
                 "main.py": "from fastapi import FastAPI\nfrom api import api_router\napp = FastAPI()\napp.include_router(api_router, prefix='/v1')\n"}
        self.assertEqual({"/v1/admin/users/{id}": "enforced"}, authn_of(files))
        app = "from fastapi import FastAPI, Depends\nfrom routes import router\napp = FastAPI({})\napp.include_router(router)\n"
        self.assertEqual({"/a/{id}": "enforced", "/b/{id}": "none"}, authn_of({
            "a/main.py": app.format("dependencies=[Depends(get_current_user)]"), "a/routes.py": users.format(name="a"),
            "b/main.py": app.format(""), "b/routes.py": users.format(name="b")}))

    def test_a_connection_is_not_the_caller(self):
        tmp = write_tree(temp_dir("psc-py-"), {"main.py": (
            "from fastapi import Depends, FastAPI\napp = FastAPI()\n@app.get('/users/{user_id}')\n"
            "def get_user(user_id: int, conn=Depends(get_user_conn)):\n    return conn.query(User).filter(User.id == user_id).first()\n")})
        ep = extract_py(FileSet.from_directory(tmp, Config()), Config()).entrypoints[0]
        self.assertEqual([(True, False)], [(op.by_id, op.scoped) for op in ep.data_ops])


class FlaskChecks(unittest.TestCase):
    ROUTE = "@{var}.route('/users/<int:id>', methods=['DELETE'])\n{under}def remove(id):\n    User.query.filter_by(id=id).delete()\n    return ''\n"

    def test_decorator_order(self):
        head = "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n"
        self.assertEqual("enforced", authn_of({"app.py": head + self.ROUTE.format(var="app", under="@login_required\n")})["/users/<int:id>"])
        self.assertEqual("none", authn_of({"app.py": head + "@login_required\n" + self.ROUTE.format(var="app", under="")})["/users/<int:id>"])

    def test_options_that_turn_a_decorator_off(self):
        head = "from flask import Flask\nfrom flask_jwt_extended import jwt_required\napp = Flask(__name__)\n"
        for deco, want in (("@jwt_required()", "enforced"), ("@jwt_required(optional=True)", "public"), ("@limiter.limit('5/minute')", "none"),
                           ("@cache.cached(60)", "none")):
            with self.subTest(deco=deco):
                self.assertEqual(want, authn_of({"app.py": head + self.ROUTE.format(var="app", under=deco + "\n")})["/users/<int:id>"])

    def test_project_decorators(self):
        head = "from functools import wraps\nfrom flask import *\napp = Flask(__name__)\ndef {name}(f):\n    @wraps(f)\n    def inner(*a, **k):\n        {check}\n        return f(*a, **k)\n    return inner\n"
        for name, check, want in (("login_required", "if g.user is None: return redirect(url_for('auth.login'))", "enforced"),
                                  ("members", "if not session.get('user_id'): abort(401)", "enforced"),
                                  ("login_required", "g.seen = True", "none"), ("timed", "start = time.time()", "none")):
            with self.subTest(name=name, check=check):
                source = head.format(name=name, check=check) + self.ROUTE.format(var="app", under=f"@{name}\n")
                self.assertEqual(want, authn_of({"app.py": source})["/users/<int:id>"])

    def test_hooks_of_the_application_reach_its_blueprints(self):
        routes = "from flask import Blueprint\nbp = Blueprint('main', __name__)\n" + self.ROUTE.format(var="bp", under="")
        app = "from flask import Flask, g, abort\nfrom routes import bp\napp = Flask(__name__)\napp.register_blueprint(bp)\n"
        hook = "@app.before_request\ndef require_login():\n    if not g.user:\n        abort(401)\n"
        self.assertEqual("enforced", authn_of({"app.py": app + hook, "routes.py": routes})["/users/<int:id>"])
        self.assertEqual("none", authn_of({"app.py": app, "routes.py": routes, "other.py": "from flask import Flask, g, abort\nother = Flask(__name__)\n" + hook.replace("@app", "@other")})["/users/<int:id>"])
        seen = routes + "@bp.before_app_request\ndef seen():\n    if current_user.is_authenticated:\n        current_user.last_seen = now()\n        db.session.commit()\n"
        self.assertEqual("none", authn_of({"app.py": app, "routes.py": seen})["/users/<int:id>"])
        guard = "from flask import Blueprint, abort\nguard = Blueprint('guard', __name__)\n@guard.before_app_request\ndef check():\n    if not current_user.is_authenticated:\n        abort(401)\n"
        with_guard = app + "from guards import guard\napp.register_blueprint(guard)\n"
        self.assertEqual("enforced", authn_of({"app.py": with_guard, "routes.py": routes, "guards.py": guard})["/users/<int:id>"])
        own = guard.replace("before_app_request", "before_request")
        self.assertEqual("none", authn_of({"app.py": with_guard, "routes.py": routes, "guards.py": own})["/users/<int:id>"])

    def test_decorators_of_a_hook(self):
        head = "from flask import Blueprint, Flask\nfrom flask_login import login_required\napp = Flask(__name__)\nbp = Blueprint('b', __name__)\n"
        tail = "app.register_blueprint(bp)\n" + self.ROUTE.format(var="bp", under="")
        hook = "def before():\n    \"\"\"Protect every endpoint.\"\"\"\n"
        for source, want in (
                ("@bp.before_request\n@login_required\n" + hook, "enforced"), ("@login_required\n@bp.before_request\n" + hook, "none"),
                ("@bp.before_request\n@cache.cached(60)\n" + hook, "none"), ("bp.before_request(login_required(lambda: None))\n", "enforced"),
                ("@login_required\n" + hook + "bp.before_request(before)\n", "enforced"), (hook + "bp.before_request(timed(before))\n", "none"),
                ("@app.before_request\n@login_required\n" + hook, "enforced")):
            with self.subTest(source=source):
                self.assertEqual(want, authn_of({"app.py": head + source + tail})["/users/<int:id>"])

    def test_methods_as_a_string_or_a_constant(self):
        tmp = write_tree(temp_dir("psc-py-"), {"app.py": (
            "from flask import Flask\napp = Flask(__name__)\nM = ['DELETE', 'PUT']\n"
            "@app.route('/a', methods='DELETE')\ndef a(): return ''\n@app.route('/b', methods=M)\ndef b(): return ''\n"
            "@app.route('/c', methods=make())\ndef c(): return ''\n@app.route('/d')\ndef d(): return ''\n")})
        eps = extract_py(FileSet.from_directory(tmp, Config()), Config()).entrypoints
        self.assertEqual(["ANY /c", "DELETE /a", "DELETE /b", "GET /d", "PUT /b"], sorted(e.id for e in eps))


class Flask(_Base):
    def test_login_required_and_before_request(self):
        eps, _ = self.extract(
            {
                "app.py": """
                from flask import Flask, Blueprint
                from flask_login import login_required
                app = Flask(__name__)
                admin = Blueprint("admin", __name__, url_prefix="/admin")

                @admin.before_request
                def check_admin():
                    if not current_user.is_authenticated or not current_user.is_admin:
                        abort(403)

                @admin.route("/users/<int:user_id>", methods=["DELETE"])
                def delete_user(user_id):
                    User.query.filter_by(id=user_id).delete()

                @app.route("/notes/<int:note_id>")
                @login_required
                def note(note_id):
                    return Note.query.get(note_id)

                @app.post("/public")
                def public_post():
                    return "ok"

                app.register_blueprint(admin)
                """
            }
        )
        self.assertEqual(("enforced", "role"), (eps["DELETE /admin/users/<int:user_id>"].authn, eps["DELETE /admin/users/<int:user_id>"].authz))
        self.assertEqual("enforced", eps["GET /notes/<int:note_id>"].authn)
        self.assertEqual("none", eps["POST /public"].authn)

    def test_blueprints_registered_in_an_application_factory(self):
        eps, _ = self.extract(
            {
                "shop/__init__.py": """
                from flask import Flask

                def create_app():
                    app = Flask(__name__)
                    from .orders import bp as orders_bp
                    from . import admin
                    app.register_blueprint(orders_bp, url_prefix="/api/orders")
                    app.register_blueprint(admin.bp)
                    return app
                """,
                "shop/orders.py": """
                from flask import Blueprint
                from flask_login import login_required
                bp = Blueprint("orders", __name__)

                @bp.get("/<int:order_id>")
                @login_required
                def show(order_id):
                    return Order.query.get_or_404(order_id).to_dict()

                @bp.post("/<int:order_id>/cancel")
                def cancel(order_id):
                    Order.query.filter_by(id=order_id).delete()
                """,
                "shop/admin.py": """
                from flask import Blueprint
                bp = Blueprint("admin", __name__, url_prefix="/admin")

                @bp.route("/stats")
                def stats():
                    return {}
                """,
            }
        )
        show = eps["GET /api/orders/<int:order_id>"]
        self.assertEqual("enforced", show.authn)
        self.assertEqual([("read", "Order", True, False)], [(o.op, o.model, o.by_id, o.scoped) for o in show.data_ops])
        self.assertEqual("none", eps["POST /api/orders/<int:order_id>/cancel"].authn,
                         "a route on a factory-registered blueprint resolves instead of reporting unknown")
        self.assertIn("GET /admin/stats", eps)


DRF_VIEWS = """
from rest_framework import viewsets
from rest_framework.permissions import IsAuthenticated
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404

class DealViewSet(viewsets.ModelViewSet):
    queryset = Deal.objects.all()
    serializer_class = DealSerializer

class AccountViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated]
    def get_queryset(self):
        return Account.objects.filter(owner=self.request.user)

@login_required
def contact_detail(request, pk):
    contact = get_object_or_404(Contact, pk=pk)
    return JsonResponse({})

@login_required
def contact_mine(request, pk):
    contact = get_object_or_404(Contact, pk=pk, owner=request.user)
    return JsonResponse({})
"""

DRF_URLS = """
from django.urls import include, path
from rest_framework.routers import DefaultRouter
from . import views
router = DefaultRouter()
router.register("deals", views.DealViewSet)
router.register(r"accounts", views.AccountViewSet, basename="account")
urlpatterns = [
    path("", include(router.urls)),
    path("contacts/<int:pk>/", views.contact_detail),
    path("contacts/<int:pk>/mine/", views.contact_mine),
]
"""


class Django(_Base):
    def test_get_object_or_404_unscoped_vs_scoped(self):
        eps, _ = self.extract({"crm/views.py": DRF_VIEWS, "crm/urls.py": DRF_URLS, "acme/urls.py": 'urlpatterns = [path("api/", include("crm.urls"))]\n'})
        detail = eps["ANY /api/contacts/<int:pk>/"]
        self.assertEqual("enforced", detail.authn)
        self.assertTrue(detail.data_ops[0].by_id)
        self.assertFalse(detail.data_ops[0].scoped)
        mine = eps["ANY /api/contacts/<int:pk>/mine/"]
        self.assertTrue(mine.data_ops[0].scoped)

    def test_modelviewset_all_queryset_unscoped(self):
        eps, _ = self.extract({"crm/views.py": DRF_VIEWS, "crm/urls.py": DRF_URLS})
        retrieve = eps["GET /deals/{pk}"]
        self.assertTrue(retrieve.data_ops[0].by_id)
        self.assertFalse(retrieve.data_ops[0].scoped)
        self.assertIn("queryset = Deal.objects.all()", retrieve.data_ops[0].text)
        self.assertIn("GET /deals", eps)
        self.assertIn("DELETE /deals/{pk}", eps)
        acct = eps["GET /accounts/{pk}"]
        self.assertTrue(acct.data_ops[0].scoped)
        self.assertEqual("enforced", acct.authn)

    def test_viewset_inherits_actions_permissions_and_queryset_from_project_base(self):
        base = """
        from rest_framework import viewsets
        from rest_framework.permissions import IsAuthenticated

        class OwnedViewSet(viewsets.ModelViewSet):
            permission_classes = [IsAuthenticated]

            def get_queryset(self):
                return self.model.objects.filter(owner=self.request.user)
        """
        views = """
        from core.views import OwnedViewSet
        from rest_framework import viewsets

        class LocalBase(viewsets.ReadOnlyModelViewSet):
            pass

        class DealViewSet(OwnedViewSet):
            model = Deal
            serializer_class = DealSerializer

        class NoteViewSet(LocalBase):
            queryset = Note.objects.all()
        """
        urls = """
        from django.urls import include, path
        from rest_framework.routers import DefaultRouter
        from . import views
        router = DefaultRouter()
        router.register("deals", views.DealViewSet, basename="deal")
        router.register("notes", views.NoteViewSet, basename="note")
        urlpatterns = [path("", include(router.urls))]
        """
        eps, _ = self.extract({"core/__init__.py": "", "core/views.py": base, "crm/views.py": views, "crm/urls.py": urls})
        for route in ("GET /deals", "POST /deals", "GET /deals/{pk}", "PUT /deals/{pk}", "DELETE /deals/{pk}"):
            self.assertIn(route, eps)
        deal = eps["DELETE /deals/{pk}"]
        self.assertEqual("enforced", deal.authn)
        self.assertTrue(deal.data_ops and deal.data_ops[0].scoped)
        subclass_line = textwrap.dedent(views).splitlines().index("class DealViewSet(OwnedViewSet):") + 1
        self.assertEqual(("crm/views.py", subclass_line), (deal.file, deal.data_ops[0].line),
                         "inherited code from another file is reported at the subclass")
        self.assertIn("GET /notes/{pk}", eps)
        self.assertNotIn("DELETE /notes/{pk}", eps)
        self.assertFalse(eps["GET /notes/{pk}"].data_ops[0].scoped)

    def test_missing_default_permission_is_none(self):
        eps, res = self.extract({"crm/views.py": DRF_VIEWS, "crm/urls.py": DRF_URLS, "acme/settings.py": "INSTALLED_APPS = ['rest_framework']\n"})
        deal = eps["GET /deals/{pk}"]
        self.assertEqual("none", deal.authn)
        self.assertTrue(any("AllowAny" in e for e in deal.authn_evidence))

    def test_default_permission_is_authenticated(self):
        eps, res = self.extract(
            {
                "crm/views.py": DRF_VIEWS,
                "crm/urls.py": DRF_URLS,
                "acme/settings.py": "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n",
            }
        )
        self.assertEqual("enforced", eps["GET /deals/{pk}"].authn)
        self.assertEqual(["rest_framework.permissions.IsAuthenticated"], res.settings["DEFAULT_PERMISSION_CLASSES"])

    def test_serializer_fields_all_recorded(self):
        _, res = self.extract(
            {"crm/serializers.py": "class UserSerializer(serializers.ModelSerializer):\n    class Meta:\n        model = User\n        fields = '__all__'\n"}
        )
        self.assertEqual([("crm/serializers.py", 4, "User")], res.settings["serializers_all_fields"])

    def test_settings_captured(self):
        _, res = self.extract(
            {
                "acme/settings.py": (
                    "SECRET_KEY = 'django-insecure-abc'\nSESSION_COOKIE_SECURE = False\nCORS_ALLOW_ALL_ORIGINS = True\n"
                    "CORS_ALLOW_CREDENTIALS = True\nINSTALLED_APPS = []\n"
                )
            }
        )
        self.assertEqual(False, res.settings["SESSION_COOKIE_SECURE"].value)
        self.assertEqual(2, res.settings["SESSION_COOKIE_SECURE"].line)
        self.assertEqual(True, res.settings["CORS_ALLOW_ALL_ORIGINS"].value)


def django(files, config=None):
    """(entrypoints by id, result) of a Django project extracted from a directory of its own."""
    tmp = write_tree(temp_dir("psc-dj-"), {k: textwrap.dedent(v) for k, v in files.items()})
    cfg = config or Config()
    res = extract_py(FileSet.from_directory(tmp, cfg), cfg)
    return {e.id: e for e in res.entrypoints}, res


class OtherRegistrations(unittest.TestCase):
    """Routes registered by a call, on a class, or through an API object."""

    FASTAPI = "from fastapi import *\nfrom flask_login import login_required\napp = FastAPI()\ndef drop(user_id: int):\n    db.query(User).filter(User.id == user_id).delete()\n"
    FLASK = ("from flask import Flask, Blueprint\nfrom flask.views import MethodView\nfrom flask_restful import Api, Resource\nfrom flask_login import login_required\n"
             "app = Flask(__name__)\nbp = Blueprint('b', __name__, url_prefix='/b')\n"
             "def drop(user_id):\n    User.query.filter_by(id=user_id).delete()\n"
             "class V(MethodView):\n    def delete(self, user_id):\n        User.query.filter_by(id=user_id).delete()\n")

    def check(self, source, want, extra=None):
        eps, res = django({"app.py": source, **(extra or {})})
        self.assertEqual(want, {i: e.authn for i, e in eps.items()})
        return res

    def test_add_api_route(self):
        self.check(self.FASTAPI + "app.add_api_route('/x/{user_id}', drop, methods=['DELETE'])\n", {"DELETE /x/{user_id}": "none"})
        self.check(self.FASTAPI + "router = APIRouter(prefix='/r', dependencies=[Depends(get_current_user)])\nrouter.add_api_route('/x/{user_id}', endpoint=drop, methods=['DELETE', 'PUT'])\napp.include_router(router)\n",
                   {"DELETE /r/x/{user_id}": "enforced", "PUT /r/x/{user_id}": "enforced"})
        self.check(self.FASTAPI + "app.add_api_route('/x/{user_id}', drop, dependencies=[Depends(get_current_user)])\n", {"GET /x/{user_id}": "enforced"})
        self.check(self.FASTAPI + "import handlers\napp.add_api_route('/x/{user_id}', handlers.drop)\n", {"GET /x/{user_id}": "none"},
                   {"handlers.py": "def drop(user_id: int):\n    pass\n"})

    def test_a_router_on_an_instance(self):
        source = ("class Users:\n    def __init__(self):\n        self.router = APIRouter(prefix='/u', dependencies=[Depends(get_current_user)])\n"
                  "        self.router.add_api_route('/x/{user_id}', self.remove, methods=['DELETE'])\n    def remove(self, user_id: int):\n        pass\n")
        self.check(self.FASTAPI + source + "app.include_router(Users().router, prefix='/v1')\n", {"DELETE /v1/u/x/{user_id}": "enforced"})
        self.check(self.FASTAPI + source + "users = Users()\napp.include_router(users.router)\n", {"DELETE /u/x/{user_id}": "enforced"})
        self.check(self.FASTAPI + source.replace(", dependencies=[Depends(get_current_user)]", ""), {"DELETE /u/x/{user_id}": "unknown"})

    def test_add_url_rule(self):
        self.check(self.FLASK + "app.add_url_rule('/x/<int:user_id>', 'drop', drop, methods=['DELETE'])\n", {"DELETE /x/<int:user_id>": "none"})
        self.check(self.FLASK + "app.add_url_rule('/x/<int:user_id>', view_func=login_required(drop), methods=['DELETE'])\n", {"DELETE /x/<int:user_id>": "enforced"})
        self.check(self.FLASK + "bp.add_url_rule('/x/<int:user_id>', view_func=V.as_view('v'))\napp.register_blueprint(bp)\n", {"DELETE /b/x/<int:user_id>": "none"})
        self.check(self.FLASK + "class W(V):\n    decorators = [login_required]\napp.add_url_rule('/x/<int:user_id>', view_func=W.as_view('w'))\n",
                   {"DELETE /x/<int:user_id>": "enforced"})

    def test_resources(self):
        resource = "class R(Resource):\n    {}def delete(self, user_id):\n        User.query.filter_by(id=user_id).delete()\n"
        self.check(self.FLASK + "api = Api(app)\n" + resource.format("") + "api.add_resource(R, '/x/<int:user_id>', '/y/<int:user_id>')\n",
                   {"DELETE /x/<int:user_id>": "none", "DELETE /y/<int:user_id>": "none"})
        self.check(self.FLASK + "api = Api(bp, prefix='/v1')\napp.register_blueprint(bp)\n" + resource.format("@login_required\n    ") + "api.add_resource(R, '/x/<int:user_id>')\n",
                   {"DELETE /b/v1/x/<int:user_id>": "enforced"})
        self.check(self.FLASK + "api = Api(app)\n" + resource.format("method_decorators = [login_required]\n    ") + "api.add_resource(R, '/x/<int:user_id>')\n",
                   {"DELETE /x/<int:user_id>": "enforced"})
        self.check(self.FLASK + "from flask_restx import Namespace\napi = Api(app)\nns = Namespace('users')\n@ns.route('/<int:user_id>')\n" + resource.format("") + "api.add_namespace(ns)\n",
                   {"DELETE /users/<int:user_id>": "none"})
        self.check(self.FLASK + "api = Api(app)\nns = api.namespace('users', path='/u')\n@ns.route('/<int:user_id>')\n" + resource.format(""),
                   {"DELETE /u/<int:user_id>": "none"})

    def test_paths_that_are_not_plain_strings(self):
        self.check("from fastapi import FastAPI\nP = '/v1'\napp = FastAPI()\n@app.get(f'{P}/a')\ndef a(): pass\n@app.get(P + '/b')\ndef b(): pass\n@app.get(load())\ndef c(): pass\n",
                   {"GET /v1/a": "none", "GET /v1/b": "none", "GET /(dynamic)": "none"})

    def test_nested_blueprints_keep_every_prefix(self):
        self.check("from flask import Flask, Blueprint\napp = Flask(__name__)\nparent = Blueprint('p', __name__, url_prefix='/p')\nchild = Blueprint('c', __name__, url_prefix='/c')\n"
                   "other = Blueprint('o', __name__, url_prefix='/o')\n@child.get('/x')\ndef x(): pass\n@other.get('/y')\ndef y(): pass\n"
                   "parent.register_blueprint(child)\nparent.register_blueprint(other, url_prefix='/n')\napp.register_blueprint(parent)\n",
                   {"GET /p/c/x": "none", "GET /p/n/y": "none"})

    def test_handlers_that_cannot_be_read_are_reported(self):
        res = self.check(self.FLASK + "from vendor import external\napp.add_url_rule('/a', view_func=make_view())\napp.add_url_rule('/b', view_func=missing)\napp.add_url_rule('/c', view_func=external)\n", {})
        self.assertEqual(1, len([n for n in res.notes if n.startswith("2 route registrations") and "app.py:" in n]), res.notes)


class DrfPermissions(unittest.TestCase):
    URLS = ("from django.urls import include, path\nfrom rest_framework.routers import DefaultRouter\nfrom . import views\n"
            "router = DefaultRouter()\nrouter.register('users', views.V)\nurlpatterns = [path('api/', include(router.urls))]\n")
    HEAD = ("from rest_framework import viewsets\nfrom rest_framework.decorators import action\nfrom rest_framework.permissions import *\n"
            "from rest_framework import permissions\n")
    ROUTES = {"list": "GET /api/users", "create": "POST /api/users", "retrieve": "GET /api/users/{pk}", "destroy": "DELETE /api/users/{pk}",
              "promote": "POST /api/users/{pk}/promote"}

    def verdicts(self, body, before="", settings="", base="viewsets.ModelViewSet"):
        files = {"app/urls.py": self.URLS, "app/views.py": (
            f"{self.HEAD}{before}\nclass V({base}):\n    queryset = User.objects.all()\n" + textwrap.indent(textwrap.dedent(body), "    "))}
        if settings:
            files["proj/settings.py"] = settings
        eps, _ = django(files)
        return {name: (eps[route].authn, eps[route].authz) for name, route in self.ROUTES.items() if route in eps}

    def authn(self, body, **kw):
        return {name: pair[0] for name, pair in self.verdicts(body, **kw).items()}

    def test_composed_permissions(self):
        for expr, want in (("[IsAuthenticated & (IsOwner | IsAdminUser)]", "enforced"), ("[IsAuthenticated | AllowAny]", "public"),
                           ("[IsAuthenticated] + EXTRA", "enforced"), ("BASE + [IsAdminUser]", "enforced"), ("(IsAuthenticated,)", "enforced"),
                           ("[]", "none"), ("get_permission_list()", "unknown"), ("[~IsAuthenticated]", "unknown")):
            with self.subTest(expr=expr):
                self.assertEqual({want}, set(self.authn(f"permission_classes = {expr}", before="BASE = [IsAuthenticated]").values()))
        self.assertEqual("enforced", self.authn("permission_classes: list = [IsAuthenticated]")["destroy"])
        self.assertEqual(("enforced", "role"), self.verdicts("permission_classes = [IsAuthenticated & IsAdminUser]")["destroy"])

    def test_read_only_permissions_are_public_for_reads(self):
        for name in ("IsAuthenticatedOrReadOnly", "DjangoModelPermissionsOrAnonReadOnly", "permissions.IsAuthenticatedOrReadOnly",
                     "IsAuthenticated | ReadOnly"):
            with self.subTest(name=name):
                got = self.authn(f"permission_classes = [{name}]", before=(
                    "class ReadOnly(BasePermission):\n    def has_permission(self, request, view):\n        return request.method in SAFE_METHODS\n"))
                self.assertEqual(("public", "enforced"), (got["list"], got["destroy"]))

    def test_get_permissions(self):
        for body, create, destroy in (
                ("permission_classes = [IsAuthenticated]\ndef get_permissions(self):\n    return [AllowAny()]\n", "public", "public"),
                ("def get_permissions(self):\n    if self.action == 'create':\n        return [AllowAny()]\n    return [IsAuthenticated()]\n", "public", "enforced"),
                ("def get_permissions(self):\n    if self.action in ('create', 'list'):\n        permission_classes = [AllowAny]\n    else:\n        permission_classes = [IsAdminUser]\n"
                 "    return [permission() for permission in permission_classes]\n", "public", "enforced"),
                ("permission_classes = [IsAuthenticated]\ndef get_permissions(self):\n    if self.request.method == 'POST':\n        return []\n    return super().get_permissions()\n", "none", "enforced"),
                ("def get_permissions(self):\n    if feature_enabled():\n        return [AllowAny()]\n    return [IsAuthenticated()]\n", "unknown", "unknown"),
                ("def get_permissions(self):\n    return build_permissions(self)\n", "unknown", "unknown")):
            with self.subTest(body=body):
                got = self.authn(body)
                self.assertEqual((create, destroy), (got["create"], got["destroy"]))

    def test_actions_override_the_class(self):
        promote = "@action(detail=True, methods=['post']{})\ndef promote(self, request, pk=None):\n    User.objects.get(pk=pk).delete()\n"
        got = self.verdicts("permission_classes = [IsAuthenticated, IsAdminUser]\n" + promote.format(", permission_classes=[AllowAny]"))
        self.assertEqual((("public", "none"), ("enforced", "role")), (got["promote"], got["destroy"]))
        got = self.verdicts("permission_classes = [AllowAny]\n" + promote.format(", permission_classes=[IsAdminUser]"))
        self.assertEqual((("enforced", "role"), "public"), (got["promote"], got["destroy"][0]))

    def test_project_permission_classes_count_for_what_they_check(self):
        def perm(body, name="has_permission", args="request, view", base="BasePermission"):
            before = f"class P({base}):\n    def {name}(self, {args}):\n" + textwrap.indent(textwrap.dedent(body), "        ")
            return self.verdicts("permission_classes = [P]", before=before)

        self.assertEqual({"none"}, {a for a, _ in perm("return True\n").values()})
        for body in ("return request.user and request.user.is_staff\n", "return bool(request.user.role == 'admin')\n", "user = request.user\nreturn user.is_authenticated\n",
                     "if request.user.is_anonymous:\n    return False\nreturn True\n", "return request.headers.get('X-Key') == KEY\n",
                     "return check(request)\n", "return super().has_permission(request, view) and request.user.has_perm('x')\n"):
            with self.subTest(body=body):
                self.assertEqual({"enforced"}, {a for a, _ in perm(body).values()})
        read_only = perm("if request.method in permissions.SAFE_METHODS:\n    return True\nreturn request.user.is_authenticated\n")
        self.assertEqual(("public", "enforced"), (read_only["list"][0], read_only["destroy"][0]))
        self.assertEqual(("enforced", "permission"), perm("return request.user.is_staff\n")["destroy"])
        self.assertEqual("unknown", perm("return feature_enabled()\n")["destroy"][0])

        owner = perm("return obj.owner == request.user\n", "has_object_permission", "request, view, obj")
        self.assertEqual((("enforced", "resource"), ("none", "none")), (owner["destroy"], owner["create"]))
        both = perm("return obj.owner == request.user\n", "has_object_permission", "request, view, obj", base="IsAuthenticated")
        self.assertEqual((("enforced", "resource"), "enforced"), (both["destroy"], both["create"][0]))

    def test_defaults_from_settings(self):
        def default(settings):
            return self.authn("pass", settings="INSTALLED_APPS = []\n" + settings)["destroy"]

        rf = "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': %s, 'PAGE_SIZE': int(os.environ.get('N', 20))}\n"
        for value, want in (("['rest_framework.permissions.IsAuthenticated']", "enforced"), ("('rest_framework.permissions.IsAuthenticated',)", "enforced"),
                            ("['rest_framework.permissions.AllowAny']", "none"), ("[]", "none"), ("env.list('PERMS')", "unknown"),
                            ("['rest_framework.permissions.IsAuthenticated'] + EXTRA", "enforced"), ("['app.perms.Custom']", "enforced")):
            with self.subTest(value=value):
                self.assertEqual(want, default(rf % value))
        self.assertEqual("enforced", default("REST_FRAMEWORK: dict = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n"))
        self.assertEqual("unknown", default("REST_FRAMEWORK = {**BASE}\n"))
        self.assertEqual("unknown", default("REST_FRAMEWORK = load()\n"))
        self.assertEqual("none", default(""))
        eps, _ = django({"app/urls.py": self.URLS, "app/views.py": self.HEAD + "class V(viewsets.ModelViewSet):\n    queryset = User.objects.all()\n",
                         "proj/settings.py": rf % "['rest_framework.permissions.AllowAny']"})
        self.assertFalse([e for e in eps["DELETE /api/users/{pk}"].authn_evidence if "not set" in e])

    def test_production_settings_win(self):
        rf = "INSTALLED_APPS = []\nREST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.%s']}\n"
        eps, _ = django({"app/urls.py": self.URLS, "app/views.py": self.HEAD + "class V(viewsets.ModelViewSet):\n    queryset = User.objects.all()\n",
                         "proj/settings/base.py": rf % "IsAuthenticated", "proj/settings/test.py": rf % "AllowAny", "proj/settings/local.py": rf % "AllowAny"})
        self.assertEqual("enforced", eps["DELETE /api/users/{pk}"].authn)

    def test_decorators_of_function_views(self):
        urls = "from django.urls import path\nfrom . import views\nurlpatterns = [path('a/<int:pk>/', views.a)]\n"
        head = "from rest_framework.decorators import *\nfrom rest_framework.permissions import *\n"
        for decorators, want in (("@api_view(['DELETE'])\n@permission_classes([IsAuthenticated])", "enforced"), ("@permission_classes([IsAuthenticated])\n@api_view(['DELETE'])", "none"),
                                 ("@login_required\n@api_view(['DELETE'])", "enforced"), ("@api_view(['DELETE'])\n@permission_classes([])", "none"),
                                 ("@members_only", "enforced"), ("@timed", "none"), ("@user_passes_test(lambda u: u.is_staff)", "enforced")):
            with self.subTest(decorators=decorators):
                eps, _ = django({"app/urls.py": urls, "app/views.py": head + (
                    "def members_only(f):\n    def inner(request, *a):\n        if not request.user.is_authenticated:\n            return redirect('/login')\n        return f(request, *a)\n    return inner\n"
                    "def timed(f):\n    def inner(*a):\n        return f(*a)\n    return inner\n"
                    f"{decorators}\ndef a(request, pk):\n    User.objects.filter(pk=pk).delete()\n")})
                self.assertEqual([want], [e.authn for e in eps.values()])

    def test_login_required_middleware_skips_drf_views(self):
        urls = self.URLS.replace("urlpatterns = [", "urlpatterns = [path('plain/<int:pk>/', views.plain), ")
        for middleware, drf in (("django.contrib.auth.middleware.LoginRequiredMiddleware", "none"), ("core.middleware.LoginRequiredMiddleware", "enforced")):
            with self.subTest(middleware=middleware):
                eps, _ = django({"app/urls.py": urls, "app/views.py": self.HEAD + (
                    "class V(viewsets.ModelViewSet):\n    queryset = User.objects.all()\ndef plain(request, pk):\n    User.objects.filter(pk=pk).delete()\n"),
                    "proj/settings.py": f"INSTALLED_APPS = []\nMIDDLEWARE = COMMON + ['{middleware}']\n"})
                self.assertEqual((drf, "enforced"), (eps["DELETE /api/users/{pk}"].authn, eps["ANY /plain/<int:pk>/"].authn))


class DjangoViews(unittest.TestCase):
    VIEW = "class {name}({base}):\n    def post(self, request, pk):\n        Account.objects.filter(pk=pk).delete()\n"
    HEAD = ("from django.views import View, generic\nfrom django.views.generic import *\nfrom django.utils.decorators import method_decorator\n"
            "from django.contrib.auth.mixins import *\nfrom django.contrib.auth.decorators import *\n")

    def routes(self, urls, views, files=None):
        eps, res = django({"app/urls.py": "from django.urls import include, path, re_path\nfrom django.contrib.auth.decorators import *\nfrom django.views.decorators.csrf import csrf_exempt\n"
                                         "from . import views\n" + urls, "app/views.py": self.HEAD + views, **(files or {})})
        return {i: e.authn for i, e in eps.items()}, eps, res

    def test_class_decorators(self):
        urls = "urlpatterns = [path('a/<int:pk>/', views.A.as_view())]\n"
        view = "    def get(self, request, pk):\n        return render(request)\n" + self.VIEW.split("\n", 1)[1]
        for before, inside, get, post in (
                ("@method_decorator(login_required, name='get')\n", "", "enforced", "none"), ("@method_decorator(login_required, name='dispatch')\n", "", "enforced", "enforced"),
                ("@method_decorator([never_cache, login_required], name='dispatch')\n", "", "enforced", "enforced"),
                ("@method_decorator(permission_required('x.y'), name='dispatch')\n", "", "enforced", "enforced"), ("@method_decorator(csrf_exempt, name='dispatch')\n", "", "none", "none"),
                ("", "    @method_decorator(login_required)\n    def dispatch(self, *a, **k):\n        return super().dispatch(*a, **k)\n", "enforced", "enforced"),
                ("", "    def dispatch(self, request, *a, **k):\n        if not request.user.is_authenticated:\n            return redirect('/login')\n        return super().dispatch(request, *a, **k)\n", "enforced", "enforced")):
            with self.subTest(before=before, inside=inside):
                got, _, _ = self.routes(urls, f"{before}class A(View):\n{inside}{view}")
                self.assertEqual({"GET /a/<int:pk>/": get, "POST /a/<int:pk>/": post}, got)

    def test_wrapped_views(self):
        views = "def transfer(request, pk):\n    Account.objects.filter(pk=pk).delete()\n" + self.VIEW.format(name="T", base="View")
        got, _, _ = self.routes("urlpatterns = [path('a/<int:pk>/', csrf_exempt(views.transfer)), path('b/<int:pk>/', login_required(views.T.as_view())),\n"
                                "  path('c/<int:pk>/', cache_page(60)(views.transfer)), path('d/<int:pk>/', staff_member_required(views.transfer))]\n", views)
        self.assertEqual({"ANY /a/<int:pk>/": "none", "POST /b/<int:pk>/": "enforced", "ANY /c/<int:pk>/": "none", "ANY /d/<int:pk>/": "enforced"}, got)

    def test_views_package_that_re_exports(self):
        eps, _ = django({
            "app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('a/<int:pk>/', views.transfer), path('b/<int:pk>/', views.Z.as_view())]\n",
            "app/views/__init__.py": "from .transfer import transfer, Z\n",
            "app/views/transfer.py": "from django.views import View\ndef transfer(request, pk):\n    pass\n" + self.VIEW.format(name="Z", base="View")})
        self.assertEqual({"ANY /a/<int:pk>/", "POST /b/<int:pk>/"}, set(eps))

    def test_same_route_in_two_apps(self):
        files = {f"{app}/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('<int:pk>/', views.V.as_view())]\n" for app in ("users", "orders")}
        files.update({"users/views.py": self.HEAD + self.VIEW.format(name="V", base="View"), "orders/views.py": self.HEAD + self.VIEW.format(name="V", base="LoginRequiredMixin, View")})
        for urls in ("from users import urls as u\nfrom orders import urls as o\nurlpatterns = [path('users/', include(u)), path('orders/', include(o))]\n",
                     "import users.urls\nimport orders.urls\nurlpatterns = [path('users/', include(users.urls)), path('orders/', include((orders.urls, 'orders')))]\n",
                     "urlpatterns = [path('users/', include('users.urls')), path('orders/', include('orders.urls', namespace='o'))]\n"):
            with self.subTest(urls=urls):
                eps, _ = django({**files, "proj/urls.py": "from django.urls import include, path\n" + urls})
                self.assertEqual({"POST /users/<int:pk>/": "none", "POST /orders/<int:pk>/": "enforced"}, {i: e.authn for i, e in eps.items()})
        _, res = django({**files, "proj/urls.py": "from django.urls import include, path\nurlpatterns = [path('x/', include(load('users'))), path('y/', include(load('orders')))]\n"})
        self.assertEqual({"users/views.py", "orders/views.py"}, {e.file for e in res.entrypoints}, "a route in one file does not hide the same route in another")

    def test_pattern_lists(self):
        views = "def a(request): pass\ndef b(request): pass\n"
        for urls, want in (
                ("urlpatterns = [path('v1/', include([path('a/', views.a), path('b/', views.b)]))]\n", {"ANY /v1/a/", "ANY /v1/b/"}),
                ("api = [path('a/', views.a)]\nurlpatterns = [path('v1/', include(api)), path('b/', views.b)]\n", {"ANY /v1/a/", "ANY /b/"}),
                ("urlpatterns = [path('a/', views.a)]\nurlpatterns += [path('b/', views.b)]\n", {"ANY /a/", "ANY /b/"}),
                ("urlpatterns = [path('a/', views.a), *([path('b/', views.b)])]\n", {"ANY /a/", "ANY /b/"}),
                ("urlpatterns: list = [path('a/', views.a)]\nif DEBUG:\n    urlpatterns = urlpatterns + [path('b/', views.b)]\n", {"ANY /a/", "ANY /b/"}),
                ("V = 'v2'\nurlpatterns = [path(f'{V}/a/', views.a), path(V + '/b/', views.b)]\n", {"ANY /v2/a/", "ANY /v2/b/"}),
                ("urlpatterns = i18n_patterns(path('a/', views.a), path('b/', views.b))\n", {"ANY /a/", "ANY /b/"}),
                ("urlpatterns = []\nurlpatterns.append(path('a/', views.a))\nurlpatterns.extend([path('b/', views.b)])\n", {"ANY /a/", "ANY /b/"})):
            with self.subTest(urls=urls):
                self.assertEqual(want, set(self.routes(urls, views)[0]))

    def test_routers(self):
        viewset = "from rest_framework import viewsets\nclass V(viewsets.ReadOnlyModelViewSet):\n    queryset = User.objects.all()\n"
        router = "from rest_framework.routers import DefaultRouter\nfrom app import views\nrouter = DefaultRouter()\nrouter.register('users', views.V)\n"
        for urls, files, want in (
                (router + "urlpatterns = router.urls\n", {}, {"GET /users", "GET /users/{pk}"}),
                (router + "urlpatterns = [path('x/', views.x)] + router.urls\n", {}, {"ANY /x/", "GET /users", "GET /users/{pk}"}),
                (router + "urlpatterns = [*router.urls]\n", {}, {"GET /users", "GET /users/{pk}"}),
                ("from .routers import router\nurlpatterns = [path('api/', include(router.urls))]\n", {"app/routers.py": router}, {"GET /api/users", "GET /api/users/{pk}"}),
                (router + "main = DefaultRouter()\nmain.registry.extend(router.registry)\nurlpatterns = [path('api/', include(main.urls))]\n", {}, {"GET /api/users", "GET /api/users/{pk}"}),
                ("urlpatterns = [path('u/', views.V.as_view({'get': 'list'}))]\n", {}, {"GET /u/"})):
            with self.subTest(urls=urls):
                self.assertEqual(want, set(self.routes(urls, viewset + "def x(request): pass\n", files)[0]))

    def test_generic_views(self):
        urls = "urlpatterns = [path('i/<int:pk>/', views.I.as_view())]\n"
        for base, body, method, op, scoped in (
                ("UpdateView", "model = Invoice", "POST", "update", False), ("DeleteView", "model = Invoice", "POST", "delete", False),
                ("generic.DetailView", "queryset = Invoice.objects.all()", "GET", "read", False), ("ListView", "model = Invoice", "GET", "list", False),
                ("DetailView", "def get_queryset(self):\n        return Invoice.objects.filter(owner=self.request.user)", "GET", "read", True)):
            with self.subTest(base=base, body=body):
                got, eps, _ = self.routes(urls, f"class I(LoginRequiredMixin, {base}):\n    {body}\n")
                self.assertEqual({f"{method} /i/<int:pk>/": "enforced"}, got)
                ops = eps[f"{method} /i/<int:pk>/"].data_ops
                self.assertEqual([(op, "Invoice", scoped)], [(o.op, o.model, o.scoped) for o in ops])
                self.assertEqual(op != "list", ops[0].by_id)
        _, eps, _ = self.routes(urls, "class I(LoginRequiredMixin, DetailView):\n    model = Invoice\n    def get_context_data(self, **kw):\n"
                                      "        return {'notes': Note.objects.filter(owner=self.request.user)}\n")
        self.assertEqual([("read", "Invoice", False), ("list", "Note", True)], [(o.op, o.model, o.scoped) for o in eps["GET /i/<int:pk>/"].data_ops])
        _, eps, _ = self.routes(urls, "class I(LoginRequiredMixin, UserPassesTestMixin, UpdateView):\n    model = Invoice\n"
                                      "    def test_func(self):\n        return self.get_object().owner == self.request.user\n")
        self.assertEqual(("enforced", "resource"), (eps["POST /i/<int:pk>/"].authn, eps["POST /i/<int:pk>/"].authz))

    def test_views_that_inherit_their_handlers(self):
        urls = "urlpatterns = [path('home/', views.Home.as_view()), path('login/', views.Login.as_view())]\n"
        got, eps, res = self.routes(urls, "from django.contrib.auth.views import LoginView\nclass Home(LoginRequiredMixin, TemplateView):\n    template_name = 'home.html'\n"
                                          "    def get_context_data(self, **kw):\n        return {'orders': Order.objects.filter(owner=self.request.user)}\nclass Login(LoginView):\n    pass\n")
        self.assertEqual({"GET /home/": "enforced"}, got)
        self.assertEqual([("list", True)], [(o.op, o.scoped) for o in eps["GET /home/"].data_ops])
        self.assertEqual([], [n for n in res.notes if "URL pattern" in n], "the handlers of LoginView are not in the scanned code")

    def test_unresolved_patterns_are_reported(self):
        _, _, res = self.routes("from django.contrib import admin\nfrom vendor.views import Login\nurlpatterns = [path('a/', views.missing), path('b/', make_view('x')), path('c/', views.ok),\n"
                                "  path('admin/', admin.site.urls), path('login/', Login.as_view()), path('v/', include('vendor.urls'))]\n", "def ok(request): pass\n")
        notes = [n for n in res.notes if "URL pattern" in n]
        self.assertEqual(1, len(notes), res.notes)
        self.assertIn("2 URL patterns", notes[0])
        self.assertIn("app/urls.py:", notes[0])


class Robustness(_Base):
    def test_syntax_error_file_is_reported_not_fatal(self):
        eps, res = self.extract(
            {
                "bad.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/x')\ndef x(:\n    pass\n",
                "good.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/y')\ndef y():\n    return 1\n",
            }
        )
        self.assertIn("GET /y", eps)
        self.assertTrue(any(e.startswith("bad.py:") for e in res.parse_errors))
        self.assertIn("GET /x", eps)
        self.assertEqual("unknown", eps["GET /x"].authn)


class Routers(unittest.TestCase):
    """Routers are found by what they were made with, and mounted where their prefix says."""

    def extract(self, files):
        return extract_py(FileSet.from_directory(write_tree(temp_dir("psc-py-"), files), Config()), Config())

    def test_imported_under_any_name(self):
        app = "from flask import Flask\ndef create_app():\n    app = Flask(__name__)\n    from .{n} import {n} as bp\n    app.register_blueprint(bp, url_prefix='/x')\n    return app\n"
        views = "from . import {n}\n@{n}.route('/items/<int:id>', methods=['DELETE'])\ndef remove(id):\n    return ''\n"
        for name in ("main", "auth", "bp"):
            with self.subTest(name=name):
                res = self.extract({"app/__init__.py": app.format(n=name), f"app/{name}/views.py": views.format(n=name),
                                    f"app/{name}/__init__.py": f"from flask import Blueprint\n{name} = Blueprint('{name}', __name__)\nfrom . import views\n"})
                self.assertEqual(["DELETE /x/items/<int:id>"], [e.id for e in res.entrypoints])
        res = self.extract({"routers.py": "from fastapi import APIRouter\nv1 = APIRouter(prefix='/v1')\n", "orders.py": "import routers\n@routers.v1.delete('/orders/{id}')\ndef remove(id: int): ...\n",
                            "main.py": "from fastapi import FastAPI\nfrom routers import v1\napp = FastAPI()\napp.include_router(v1)\n"})
        self.assertEqual(["DELETE /v1/orders/{id}"], [e.id for e in res.entrypoints])

    def test_a_router_that_is_not_in_the_scan_is_counted(self):
        route = "@{var}.get('{path}')\ndef read():\n    return 1\n"
        for head, var, path, unread in (
                ("from shared_lib import server\n", "server", "/x", 1), ("from factory import make\nserver = make()\n", "server", "/x", 1),
                ("from shared_lib import cache\n", "cache", "key", 0), ("cache = Cache()\n", "cache", "/key", 0)):
            with self.subTest(head=head, path=path):
                res = self.extract({"a.py": head + route.format(var=var, path=path), "factory.py": "def make():\n    return load()\n"})
                self.assertEqual((unread, unread), (res.unread_routes, len(res.notes)))
        nested = "def register(server):\n    @server.post('/x')\n    def create():\n        return 1\n"
        self.assertEqual(1, self.extract({"a.py": nested}).unread_routes)

    def test_prefixes_that_are_not_literals(self):
        main = ("from fastapi import APIRouter, FastAPI\nimport paths\nfrom config import settings\nPREFIX = '/customers'\napp = FastAPI()\n"
                "router = APIRouter({own})\n@router.get('/')\ndef read(): ...\napp.include_router(router{mount})\n")
        for own, mount, path in (
                ("", ", prefix=f'{settings.API}/customers'", "/(dynamic)/customers/"), ("", ", prefix=settings.API", "/(dynamic)/"),
                ("prefix=PREFIX", "", "/customers/"), ("", ", prefix=paths.V1 + '/a'", "/v1/a/"), ("prefix=os.getenv('BASE')", "", "/(dynamic)/"),
                ("prefix=''", ", prefix=None", "/"), ("", "", "/")):
            with self.subTest(own=own, mount=mount):
                res = self.extract({"main.py": main.format(own=own, mount=mount), "paths.py": "V1 = '/v1'\n"})
                self.assertEqual(["GET " + path], [e.id for e in res.entrypoints])

    def test_blueprint_and_namespace_prefixes(self):
        blueprint = "from flask import *\nBASE = '/base'\napp = Flask(__name__)\nbp = Blueprint('b', __name__, url_prefix=BASE)\n@bp.get('/')\ndef read(): return ''\napp.register_blueprint(bp{})\n"
        for mount, path in (("", "/base/"), (", url_prefix=None", "/base/"), (", url_prefix=''", "/"), (", url_prefix=cfg.URL", "/(dynamic)/")):
            with self.subTest(mount=mount):
                self.assertEqual(["GET " + path], [e.id for e in self.extract({"app.py": blueprint.format(mount)}).entrypoints])
        namespace = "from flask import Flask\nfrom flask_restx import Api, Resource\napp = Flask(__name__)\napi = Api(app)\nns = api.namespace('users', path=cfg.URL)\n@ns.route('/')\nclass Users(Resource):\n    def get(self): return []\n"
        self.assertEqual(["GET /(dynamic)/"], [e.id for e in self.extract({"app.py": namespace}).entrypoints])


class SecuritySchemes(unittest.TestCase):
    SCHEMES = {"HTTPBearer": "", "HTTPBasic": "", "HTTPDigest": "", "OAuth2PasswordBearer": "tokenUrl='t'", "OAuth2AuthorizationCodeBearer": "authorizationUrl='a', tokenUrl='t'",
               "OAuth2": "", "OpenIdConnect": "openIdConnectUrl='u'", "APIKeyHeader": "name='X-API-Key'", "APIKeyCookie": "name='key'", "APIKeyQuery": "name='key'"}

    def verdicts(self, scheme, depends):
        main = f"from fastapi import *\nfrom fastapi.security import *\nscheme = {scheme}\ndef get_api_key(key: str = Security(scheme)):\n    return key\napp = FastAPI()\n@app.post('/x')\ndef create(c=Depends({depends})):\n    db.add(Order())\n"
        tmp = write_tree(temp_dir("psc-py-"), {"main.py": main})
        return [(e.authn, e.authz) for e in extract_py(FileSet.from_directory(tmp, Config()), Config()).entrypoints]

    def test_every_scheme(self):
        for name, args in self.SCHEMES.items():
            for off, want in (("", "enforced"), ("auto_error=False", "public")):
                scheme = f"{name}({', '.join(a for a in (args, off) if a)})"
                for depends in ("scheme", "get_api_key") + ((scheme,) if name in ("HTTPBearer", "HTTPBasic") else ()):
                    with self.subTest(scheme=scheme, depends=depends):
                        self.assertEqual([(want, "none")], self.verdicts(scheme, depends))


class Credentials(unittest.TestCase):
    """What the code does with a request that carries no valid credential decides, not what it is called."""

    HEAD = (
        "from fastapi import *\nfrom fastapi.security import *\nfrom db import get_db, Order\nimport jwt\napp = FastAPI()\n"
        "oauth2 = OAuth2PasswordBearer(tokenUrl='token')\nsoft = OAuth2PasswordBearer(tokenUrl='token', auto_error=False)\n"
        "credentials_exception = HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)\n")
    OPTIONAL = "def dep(request: Request):\n    token = request.headers.get('authorization')\n    if not token:\n        return None\n    return jwt.decode(token, K, algorithms=['HS256'])\n"

    def route(self, params, body=""):
        return f"@app.post('/orders')\nasync def create({params}, db=Depends(get_db)):\n    order = Order()\n{body}    db.add(order)\n"

    def test_dependencies(self):
        for label, source, want in (
                ('docs get_token_header 400', "async def dep(x_token: Annotated[str, Header()]):\n    if x_token != 'fake':\n        raise HTTPException(status_code=400, detail='X-Token header invalid')\n", 'enforced'),
                ('api key 403', "async def dep(api_key: str = Security(APIKeyHeader(name='X-API-Key', auto_error=False))):\n    if api_key != KEY:\n        raise HTTPException(status_code=403)\n", 'enforced'),
                ('verify_key header', "def dep(request: Request):\n    key = request.headers.get('X-API-Key', '')\n    if not secrets.compare_digest(key, KEY):\n        raise HTTPException(403)\n", 'enforced'),
                ('db lookup', 'def dep(x_api_key: str = Header(None), db=Depends(get_db)):\n    row = db.query(Key).filter(Key.value == x_api_key).first()\n    if row is None:\n        raise HTTPException(401)\n    return row\n', 'enforced'),
                ('module exception', 'def dep(token: str = Depends(soft)):\n    user = lookup(token)\n    if not user:\n        raise credentials_exception\n    return user\n', 'enforced'),
                ('rate limit', 'def dep(request: Request):\n    if hits(request) > 5:\n        raise HTTPException(429)\n', 'none'),
                ('csrf', 'def dep(x_csrf_token: str = Header()):\n    if x_csrf_token != cookie():\n        raise HTTPException(403)\n', 'none'),
                ('feature flag 404', 'def dep():\n    if not settings.BETA:\n        raise HTTPException(404)\n', 'none'),
                ('pagination', 'def dep(limit: int = 10):\n    if limit > 100:\n        raise HTTPException(400)\n    return limit\n', 'none'),
                ('optional None', "def dep(request: Request):\n    token = request.headers.get('authorization')\n    if not token:\n        return None\n    return jwt.decode(token, K, algorithms=['HS256'])\n", 'none'),
                ('get_current_user soft None', "def dep(token: str = Depends(soft)):\n    if token is None:\n        return None\n    try:\n        return jwt.decode(token, K, algorithms=['HS256'])\n    except jwt.PyJWTError:\n        return None\n", 'none'),
                ('decode except None, strict scheme', "def dep(token: str = Depends(oauth2)):\n    try:\n        payload = jwt.decode(token, K, algorithms=['HS256'])\n    except jwt.PyJWTError:\n        return None\n    return payload\n", 'none'),
                ('outer dep rejects', "def opt(token: str = Depends(soft)):\n    if not token:\n        return None\n    return jwt.decode(token, K, algorithms=['HS256'])\ndef dep(user=Depends(opt)):\n    if user is None:\n        raise HTTPException(401)\n    return user\n", 'enforced'),
                ('docs get_current_user', "def dep(token: Annotated[str, Depends(oauth2)]):\n    try:\n        payload = jwt.decode(token, K, algorithms=['HS256'])\n        username = payload.get('sub')\n        if username is None:\n            raise credentials_exception\n    except InvalidTokenError:\n        raise credentials_exception\n    user = get_user(fake_db, username=username)\n    if user is None:\n        raise credentials_exception\n    return user\n", 'enforced'),
                ('deleted user None after decode', "def dep(token: str = Depends(oauth2)):\n    payload = jwt.decode(token, K, algorithms=['HS256'])\n    user = find(payload['sub'])\n    if user is None:\n        return None\n    return user\n", 'enforced'),
                ('auth disabled flag', "def dep(request: Request):\n    if settings.AUTH_DISABLED:\n        return None\n    token = request.headers.get('authorization')\n    if not token:\n        raise HTTPException(401)\n    return jwt.decode(token, K, algorithms=['HS256'])\n", 'enforced'),
                ('success return bare', 'def dep(x_api_key: str = Header()):\n    if x_api_key in KEYS:\n        return\n    raise HTTPException(401)\n', 'enforced'),
                ('docs fake decode', 'def fake_decode_token(token):\n    return User(username=token)\ndef dep(token: Annotated[str, Depends(oauth2)]):\n    user = fake_decode_token(token)\n    return user\n', 'enforced'),
                ('db generator', 'def dep():\n    db = SessionLocal()\n    try:\n        yield db\n    finally:\n        db.close()\n', 'none'),
                ('request id', "def dep(request: Request):\n    rid = request.headers.get('x-request-id')\n    if not rid:\n        return None\n    return rid\n", 'none'),
                ('JWTBearer', "class Dep(HTTPBearer):\n    async def __call__(self, request: Request):\n        credentials = await super().__call__(request)\n        if credentials:\n            if not self.verify_jwt(credentials.credentials):\n                raise HTTPException(status_code=403, detail='Invalid token')\n            return credentials.credentials\n        else:\n            raise HTTPException(status_code=403, detail='Invalid code')\ndep = Dep()\n", 'enforced'),
                ('none if else', "def dep(request: Request):\n    user = None\n    sid = request.cookies.get('sid')\n    if sid:\n        user = load(sid)\n    return user\n", 'none'),
        ):
            with self.subTest(label):
                self.assertEqual({"/orders": want}, authn_of({"main.py": self.HEAD + source + self.route("user=Depends(dep)")}))

    def test_a_dependency_without_a_user_and_the_handler(self):
        for label, source, want in (
                ('opt + json error', "    if not user:\n        return {'error': 'sign in'}\n", 'enforced'),
                ('opt + guest branch', '    if not user:\n        return create_guest(db)\n', 'none'),
                ('opt + RedirectResponse', "    if not user:\n        return RedirectResponse('/login')\n", 'enforced'),
                ('opt + 404', '    if not user:\n        raise HTTPException(404)\n', 'enforced'),
                ('optional + handler check', '    if user is None:\n        raise HTTPException(401)\n', 'enforced'),
                ('optional + handler check nested', '    if order.private:\n        if user is None:\n            raise HTTPException(401)\n', 'none'),
        ):
            with self.subTest(label):
                self.assertEqual({"/orders": want}, authn_of({"main.py": self.HEAD + self.OPTIONAL + self.route("user=Depends(dep)", source)}))

    def test_a_dependency_that_is_named_optional(self):
        named = self.HEAD + self.OPTIONAL.replace("def dep", "def get_optional_user")
        check = "    if user is None:\n        raise HTTPException(401)\n"
        for body, want in (("", "public"), (check, "enforced"), ("    if user:\n        order.owner = user\n", "public")):
            with self.subTest(body=body):
                self.assertEqual({"/orders": want}, authn_of({"main.py": named + self.route("user=Depends(get_optional_user)", body)}))

    def test_handlers(self):
        for label, source, want in (
                ('login form', ('form: OAuth2PasswordRequestForm = Depends()', '    user = authenticate_user(db, form.username, form.password)\n    if not user:\n        raise HTTPException(status_code=401)\n'), 'none'),
                ('relay', ('order_in: Order', '    r = httpx.get(URL)\n    if r.status_code == 401:\n        raise HTTPException(401)\n'), 'none'),
                ('header key', ('request: Request', "    if request.headers.get('X-API-Key') != KEY:\n        raise HTTPException(401)\n"), 'enforced'),
                ('whole request', ('request: Request', '    user = external(request)\n    if not user:\n        raise HTTPException(401)\n'), 'unknown'),
                ('body missing', ('request: Request', '    data = await request.json()\n    if not data:\n        raise HTTPException(401)\n'), 'none'),
                ('header param', ('x_token: str = Header(None)', '    if x_token is None:\n        raise HTTPException(401)\n'), 'enforced'),
                ('walrus', ('request: Request', "    if not (user := load(request.cookies.get('sid'))):\n        raise HTTPException(401)\n"), 'enforced'),
        ):
            with self.subTest(label):
                self.assertEqual({"/orders": want}, authn_of({"main.py": self.HEAD + self.route(*source)}))

    def test_flask(self):
        for label, source, want in (
                ('require_key abort', "from functools import wraps\nfrom flask import *\napp = Flask(__name__)\ndef require_key(f):\n    @wraps(f)\n    def inner(*a, **kw):\n        if request.headers.get('X-API-Key') != current_app.config['KEY']:\n            abort(401)\n        return f(*a, **kw)\n    return inner\n@app.post('/orders')\n@require_key\ndef create():\n    db.session.add(Order())\n    return ''\n", 'enforced'),
                ('check_secret json', "from functools import wraps\nfrom flask import *\napp = Flask(__name__)\ndef check_secret(f):\n    @wraps(f)\n    def inner(*a, **kw):\n        if request.headers.get('X-Secret') != KEY:\n            return jsonify(error='no'), 401\n        return f(*a, **kw)\n    return inner\n@app.post('/orders')\n@check_secret\ndef create():\n    db.session.add(Order())\n    return ''\n", 'enforced'),
                ('internal_only 403', "from functools import wraps\nfrom flask import *\napp = Flask(__name__)\ndef internal_only(f):\n    @wraps(f)\n    def inner(*a, **kw):\n        if request.headers.get('X-Internal-Token') != KEY:\n            abort(403)\n        return f(*a, **kw)\n    return inner\n@app.post('/orders')\n@internal_only\ndef create():\n    db.session.add(Order())\n    return ''\n", 'enforced'),
                ('ip check 403', "from functools import wraps\nfrom flask import *\napp = Flask(__name__)\ndef internal_only(f):\n    @wraps(f)\n    def inner(*a, **kw):\n        if request.remote_addr not in HOSTS:\n            abort(403)\n        return f(*a, **kw)\n    return inner\n@app.post('/orders')\n@internal_only\ndef create():\n    db.session.add(Order())\n    return ''\n", 'none'),
                ('maintenance', "from functools import wraps\nfrom flask import *\napp = Flask(__name__)\ndef maintenance(f):\n    @wraps(f)\n    def inner(*a, **kw):\n        if current_app.config['DOWN']:\n            abort(503)\n        return f(*a, **kw)\n    return inner\n@app.post('/orders')\n@maintenance\ndef create():\n    db.session.add(Order())\n    return ''\n", 'none'),
                ('handler', "from functools import wraps\nfrom flask import *\napp = Flask(__name__)\n@app.post('/orders')\ndef create():\n    if request.headers.get('X-API-Key') != KEY:\n        return jsonify(error='no'), 401\n    db.session.add(Order())\n    return ''\n", 'enforced'),
                ('handler login', "from functools import wraps\nfrom flask import *\napp = Flask(__name__)\n@app.post('/orders')\ndef create():\n    user = User.query.filter_by(name=request.form['u']).first()\n    if user is None or not check_password_hash(user.pw, request.form['p']):\n        abort(401)\n    db.session.add(Order())\n    return ''\n", 'none'),
                ('hook key', "from functools import wraps\nfrom flask import *\napp = Flask(__name__)\n@app.before_request\ndef check():\n    if request.headers.get('X-API-Key') != KEY:\n        abort(401)\n@app.post('/orders')\ndef create():\n    db.session.add(Order())\n    return ''\n", 'enforced'),
                ('hook on a path', "from functools import wraps\nfrom flask import *\napp = Flask(__name__)\n@app.before_request\ndef check():\n    if request.path.startswith('/admin') and request.headers.get('X-API-Key') != KEY:\n        abort(401)\n@app.post('/orders')\ndef create():\n    db.session.add(Order())\n    return ''\n", 'unknown'),
                ('hook maintenance', "from functools import wraps\nfrom flask import *\napp = Flask(__name__)\n@app.before_request\ndef check():\n    if DOWN:\n        abort(503)\n@app.post('/orders')\ndef create():\n    db.session.add(Order())\n    return ''\n", 'none'),
        ):
            with self.subTest(label):
                self.assertEqual({"/orders": want}, authn_of({"app.py": source}))


class OwnGetObject(unittest.TestCase):
    """What a view's own ``get_object`` reads and checks is part of its handlers."""

    HEAD = ("from django.shortcuts import get_object_or_404\nfrom rest_framework import generics, permissions\nfrom rest_framework.views import APIView\n"
            "class IsOwner(permissions.BasePermission):\n    def has_object_permission(self, request, view, obj):\n        return obj.owner == request.user\n")
    PLAIN = "        return Note.objects.get(pk=pk)\n"

    def authz(self, getter, base="APIView", perms="permissions.IsAuthenticated, IsOwner", mixin=""):
        handler = "" if base != "APIView" else "    def delete(self, request, pk):\n        self.get_object(pk).delete()\n"
        body = "" if getter is None else f"    def get_object(self, pk=None):\n{getter}"
        views = self.HEAD + (f"class Found:\n{body}" if mixin else "") + (
            f"class N({mixin}{base}):\n    queryset = Note.objects.all()\n    permission_classes = [{perms}]\n{'' if mixin else body}{handler}")
        eps, _ = django({"app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('n/<int:pk>/', views.N.as_view())]\n", "app/views.py": views})
        ep = eps["DELETE /n/<int:pk>/"]
        return ep.authz, any("never calls check_object_permissions" in e for e in ep.authz_evidence)

    def test_object_permissions_need_the_call(self):
        for base in ("APIView", "generics.DestroyAPIView"):
            with self.subTest(base=base):
                self.assertEqual(("none", True), self.authz(self.PLAIN, base))
                self.assertEqual(("none", True), self.authz("        return get_object_or_404(Note, pk=pk)\n", base, mixin="Found, "))
                self.assertEqual(("resource", False), self.authz("        note = Note.objects.get(pk=pk)\n        self.check_object_permissions(self.request, note)\n        return note\n", base))
                self.assertEqual(("resource", False), self.authz("        return super().get_object()\n", base))
        self.assertEqual(("resource", False), self.authz(None, "generics.DestroyAPIView"))

    def test_a_check_call_without_object_permissions_is_no_check(self):
        checked = "        note = Note.objects.get(pk=pk)\n        self.check_object_permissions(self.request, note)\n        return note\n"
        self.assertEqual("none", self.authz(checked, perms="permissions.IsAuthenticated")[0])

    def test_checks_in_get_object(self):
        owner = "        note = super().get_object()\n        if note.owner != self.request.user:\n            raise PermissionDenied\n        return note\n"
        for base in ("APIView", "generics.DestroyAPIView"):
            with self.subTest(base=base):
                self.assertEqual("resource", self.authz(owner, base, "permissions.IsAuthenticated")[0])
                self.assertEqual("scoped-query", self.authz("        return get_object_or_404(Note, pk=pk, owner=self.request.user)\n", base, "permissions.IsAuthenticated")[0])


class SeveralDjangoProjects(unittest.TestCase):
    """Each project is judged by its own settings."""

    LOCKED = "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n"
    VIEWS = "from rest_framework.views import APIView\nclass Create(APIView):\n    def post(self, request):\n        Order.objects.create(name='x')\n"

    def app(self, folder, route):
        return {f"{folder}/urls.py": f"from django.urls import path\nfrom .views import Create\nurlpatterns = [path('{route}/', Create.as_view())]\n", f"{folder}/views.py": self.VIEWS}

    def authn(self, files):
        eps, res = django(files)
        return {e.path.strip("/"): e.authn for e in eps.values()}, res.notes

    def test_projects_found_by_their_url_configuration(self):
        for open_one, locked in (("alpha", "zeta"), ("zeta", "alpha")):
            files = {}
            for name in (open_one, locked):
                files.update(self.app(f"services/{name}/{name}", name))
                files[f"services/{name}/{name}/settings.py"] = f"INSTALLED_APPS = []\nROOT_URLCONF = '{name}.urls'\n" + (self.LOCKED if name == locked else "")
            with self.subTest(open=open_one):
                self.assertEqual(({open_one: "none", locked: "enforced"}, []), self.authn(files))

    def test_projects_found_by_manage_py(self):
        files = {"a/manage.py": "", "b/manage.py": "", "a/config/settings/base.py": "INSTALLED_APPS = []\n" + self.LOCKED, "a/config/settings/production.py": "from .base import *\nDEBUG = False\n",
                 "b/config/settings.py": "INSTALLED_APPS = []\n", **self.app("a/apps/orders", "a"), **self.app("b/apps/orders", "b")}
        self.assertEqual(({"a": "enforced", "b": "none"}, []), self.authn(files))

    def test_an_app_outside_the_projects(self):
        files = {"a/manage.py": "", "b/manage.py": "", "a/settings.py": "INSTALLED_APPS = []\n" + self.LOCKED, "b/settings.py": "INSTALLED_APPS = []\n", **self.app("libs/orders", "shared")}
        got, notes = self.authn(files)
        self.assertEqual({"shared": "unknown"}, got)
        self.assertEqual(1, len(notes))
        files["b/settings.py"] += self.LOCKED
        self.assertEqual(({"shared": "enforced"}, []), self.authn(files))

    def test_one_project_with_apps_elsewhere(self):
        files = {"config/settings/base.py": "INSTALLED_APPS = []\nROOT_URLCONF = 'config.urls'\n" + self.LOCKED, "config/settings/local.py": "from .base import *\nROOT_URLCONF = 'config.urls'\n",
                 "config/urls.py": "from django.urls import include, path\nurlpatterns = [path('v1/', include('apps.orders.urls'))]\n", **self.app("apps/orders", "o")}
        self.assertEqual(({"v1/o": "enforced"}, []), self.authn(files))


if __name__ == "__main__":
    unittest.main()
