import shutil
import textwrap
import unittest

from tests.helpers import hits, scan_files

from permiscope.rules import tokens


class _Base(unittest.TestCase):
    def scan(self, files):
        result = scan_files({k: textwrap.dedent(v) for k, v in files.items()})
        self.addCleanup(shutil.rmtree, result.root, True)
        self.assertEqual([], result.coverage.rule_errors)
        return result


def sign(payload: str, options: str = "{ expiresIn: '15m' }", fn: str = "issueAccessToken") -> str:
    return f"""
    import jwt from 'jsonwebtoken';
    export function {fn}(user) {{
      return jwt.sign({payload}, process.env.JWT_SECRET, {options});
    }}
    """


class DurationTests(unittest.TestCase):
    def test_ms_strings(self):
        self.assertEqual(7 * 86400, tokens._duration_string("7d", 0.001))
        self.assertEqual(900, tokens._duration_string("15 minutes", 0.001))
        self.assertEqual(2, tokens._duration_string("2000", 0.001))
        self.assertIsNone(tokens._duration_string("2000", None))
        self.assertIsNone(tokens._duration_string("soon", 0.001))

    def test_human(self):
        self.assertEqual("8 hours", tokens._human(8 * 3600))
        self.assertEqual("30 days", tokens._human(30 * 86400))
        self.assertEqual("1.5 days", tokens._human(36 * 3600))
        self.assertEqual("1 year", tokens._human(365.25 * 86400))

    def test_arith(self):
        self.assertEqual(604800, tokens._arith("60 * 60 * 24 * 7"))
        self.assertIsNone(tokens._arith("Date.now() + 1"))


class ImportNameTests(_Base):
    def test_issuance_is_found_under_any_import_name(self):
        payload = "{ sub: user.id, permissions: user.permissions }"
        for files in (
            {"src/t.js": f"const {{ sign }} = require('jsonwebtoken');\nexports.issue = (user) => sign({payload}, KEY);\n"},
            {"src/t.ts": f"import {{ sign as mint }} from 'jsonwebtoken';\nexport const issue = (user) => mint({payload}, KEY);\n"},
            {"app/t.py": "from jwt import encode\ndef issue(user):\n"
                         "    return encode({'sub': user.id, 'permissions': user.permissions}, KEY, algorithm='HS256')\n"},
            {"app/t.py": "import jwt as pyjwt\ndef issue(user):\n"
                         "    return pyjwt.encode({'sub': user.id, 'permissions': user.permissions}, KEY, algorithm='HS256')\n"},
        ):
            with self.subTest(files):
                self.assertEqual(1, len(hits(self.scan(files), "PSC-TOKEN-001")))
        other = {"src/t.js": f"const {{ sign }} = require('./requests');\nexports.call = (user) => sign({payload}, KEY);\n"}
        self.assertEqual([], hits(self.scan(other), "PSC-TOKEN-001"))


class AuthzClaimsTests(_Base):
    def test_permission_list_in_token(self):
        result = self.scan({"src/tokens.ts": sign("{ sub: user.id, permissions: user.permissions.map((p) => p.name), groups: user.groups }",
                                                  "{ expiresIn: '1h' }")})
        found = hits(result, "PSC-TOKEN-001")
        self.assertEqual(1, len(found))
        self.assertIn("`permissions`", found[0].message)
        self.assertIn("4 KB", found[0].message)
        self.assertEqual("low", found[0].severity)

    def test_long_lived_roles_list_is_medium(self):
        result = self.scan({"app/auth.py": """
            from datetime import datetime, timedelta, timezone
            import jwt

            def create_access_token(user):
                payload = {"sub": str(user.id), "roles": [r.name for r in user.roles],
                           "exp": datetime.now(timezone.utc) + timedelta(days=7)}
                return jwt.encode(payload, KEY, algorithm="HS256")
            """})
        found = hits(result, "PSC-TOKEN-001")
        self.assertEqual(1, len(found))
        self.assertEqual("medium", found[0].severity)
        self.assertIn("7 days", found[0].message)

    def test_single_role_short_lived_is_fine(self):
        result = self.scan({"src/tokens.ts": sign("{ sub: user.id, role: user.role, orgId: user.orgId }")})
        self.assertEqual([], hits(result, "PSC-TOKEN-001"))

    def test_single_role_long_lived(self):
        result = self.scan({"src/tokens.ts": sign("{ sub: user.id, role: user.role }", "{ expiresIn: '12h' }")})
        self.assertEqual(1, len(hits(result, "PSC-TOKEN-001")))

    def test_identity_only_claims(self):
        result = self.scan({"src/tokens.ts": sign("{ sub: user.id, orgId: user.orgId }", "{ expiresIn: '30d' }")})
        self.assertEqual([], hits(result, "PSC-TOKEN-001"))

    def test_single_purpose_token_skipped(self):
        result = self.scan({"src/tokens.ts": sign("{ sub: user.id, roles: user.roles }", "{ expiresIn: '7d' }",
                                                  fn="createInviteToken")})
        self.assertEqual([], hits(result, "PSC-TOKEN-001"))

    def test_nextauth_jwt_callback(self):
        result = self.scan({"auth.ts": """
            import NextAuth from 'next-auth';
            export const { handlers, auth } = NextAuth({
              providers: [],
              callbacks: {
                async jwt({ token, user }) {
                  if (user) token.permissions = await loadPermissions(user.id);
                  return token;
                },
              },
            });
            """})
        found = hits(result, "PSC-TOKEN-001")
        self.assertEqual(1, len(found))
        self.assertEqual("medium", found[0].confidence)

    def test_firebase_custom_claims(self):
        result = self.scan({"functions/claims.ts": """
            import { getAuth } from 'firebase-admin/auth';
            export async function syncClaims(uid, perms) {
              await getAuth().setCustomUserClaims(uid, { permissions: perms, orgs: ['a', 'b'] });
            }
            """})
        found = hits(result, "PSC-TOKEN-001")
        self.assertEqual(1, len(found))
        self.assertIn("1,000 bytes", found[0].message)

    def test_auth0_action_claims(self):
        result = self.scan({"actions/post-login.js": """
            exports.onExecutePostLogin = async (event, api) => {
              api.accessToken.setCustomClaim('https://acme.example/roles', event.authorization.roles);
            };
            """})
        self.assertEqual(1, len(hits(result, "PSC-TOKEN-001")))


class WordingTests(_Base):
    def test_a_token_that_never_expires_is_not_said_to_expire(self):
        issue = "import jwt from 'jsonwebtoken';\nexport const issue = (user) => jwt.sign({ sub: user.id, roles: user.roles, org_id: user.orgId }, KEY%s);\n"
        logout = "export function logout(req, res) {\n  res.clearCookie('token');\n  res.end();\n}\n"
        offboard = "export const disable = (id) => prisma.user.update({ where: { id }, data: { active: false } });\n"
        for options in ("", ", { expiresIn: '30d' }"):
            never = not options
            for files in ({"src/t.ts": issue % options}, {"src/t.ts": issue % options, "src/o.ts": logout + offboard}):
                for rule_id in ("PSC-TOKEN-001", "PSC-TOKEN-005", "PSC-TOKEN-006"):
                    for f in hits(self.scan(files), rule_id):
                        with self.subTest(rule=rule_id, options=options, message=f.message):
                            self.assertNotRegex(f.message, r"(?:before|until)[^.,]*never")
                            self.assertRegex(f.message, "never expire" if never else "expires")
        seen = {f.rule_id for f in self.scan({"src/t.ts": issue % "", "src/o.ts": logout + offboard}).findings}
        self.assertLessEqual({"PSC-TOKEN-001", "PSC-TOKEN-005", "PSC-TOKEN-006"}, seen)

    def test_only_a_readable_token_is_called_readable(self):
        options = ("import NextAuth from 'next-auth';\nexport const authOptions = {\n  session: { strategy: 'jwt' },\n%s"
                   "  callbacks: { async jwt({ token, user }) { token.roles = user.roles; return token; } },\n};\n")
        readable = "can read your authorization model"
        for extra, expected in (("", False), ("  jwt: { maxAge: 3600 },\n", False),
                                ("  jwt: { encode: async ({ token }) => sign(token, KEY), decode },\n", True),
                                ("  jwt: { async encode({ token }) { return sign(token, KEY); } },\n", True)):
            with self.subTest(extra=extra):
                found = hits(self.scan({"src/auth.ts": options % extra}), "PSC-TOKEN-001")
                self.assertEqual([expected], [readable in f.message for f in found])
        signed = hits(self.scan({"src/t.ts": sign("{ sub: user.id, roles: user.roles }", "{ expiresIn: '1h' }")}), "PSC-TOKEN-001")
        self.assertIn(readable, signed[0].message)


class NoExpiryTests(_Base):
    """Issuers whose lifetime is a module or plugin default, or a claim: what PSC-AUTHN-016 says about each."""

    def found(self, files):
        return [(f.confidence, bool(f.assumptions)) for f in hits(self.scan(files), "PSC-AUTHN-016")]

    def test_nestjs(self):
        service = ("import { JwtService } from '@nestjs/jwt';\nexport class AuthService {\n  constructor(private jwtService: JwtService) {}\n"
                   "  async login(user) {\n    const payload = { sub: user.id };\n    return this.jwtService.signAsync(%s);\n  }\n}\n")
        module = "import { JwtModule } from '@nestjs/jwt';\nexport const jwt = JwtModule.%s;\n"
        never, unknown = [("high", False)], [("low", True)]
        for options, call, expected in (
            ("register({ secret: KEY })", "payload", never),
            ("register({ secret: KEY })", "payload, { secret: KEY }", never),
            ("registerAsync({ useFactory: () => ({ secret: process.env.KEY }) })", "payload", never),
            ("register({ secret: KEY, signOptions: { algorithm: 'RS256' } })", "payload", never),
            ("register({ secret: KEY, signOptions: { expiresIn: '15m' } })", "payload", []),
            ("registerAsync({ useFactory: (c) => ({ secret: KEY, signOptions: { expiresIn: c.get('TTL') } }) })", "payload", []),
            ("register({ secret: KEY })", "payload, { expiresIn: '15m' }", []),
            ("register({ secret: KEY })", "{ ...payload, exp: inAnHour() }", []),
            # What sets the lifetime was not read.
            ("register({ secret: KEY, signOptions: options })", "payload", unknown),
            ("register({ secret: KEY, ...shared })", "payload", unknown),
            ("registerAsync({ useFactory: (c) => c.get('jwt') })", "payload", unknown),
            ("registerAsync({ useClass: JwtConfig })", "payload", unknown),
            ("register(jwtOptions)", "payload", unknown),
            ("register({ secret: KEY })", "payload, options", unknown),
            ("register({ secret: KEY })", "buildClaims(user)", unknown),
        ):
            with self.subTest(options=options, call=call):
                self.assertEqual(expected, self.found({"src/auth.module.ts": module % options, "src/auth.service.ts": service % call}))
        self.assertEqual(unknown, self.found({"src/auth.service.ts": service % "payload"}), "no module was found")
        result = self.scan({"src/auth.module.ts": module % "register({ secret: KEY })", "src/auth.service.ts": service % "payload"})
        self.assertIn("never expires", hits(result, "PSC-TOKEN-005")[0].message)

    def test_fastify(self):
        app = ("import fastifyJwt from '@fastify/jwt';\napp.register(fastifyJwt, %s);\n"
               "app.post('/login', async (req, reply) => reply.send({ token: await reply.jwtSign(%s) }));\n")
        for options, call, expected in (
            ("{ secret: KEY }", "{ sub: user.id }", [("high", False)]),
            ("{ secret: KEY, sign: { expiresIn: '15m' } }", "{ sub: user.id }", []),
            ("{ secret: KEY }", "{ sub: user.id }, { expiresIn: '15m' }", []),
            ("{ secret: KEY }", "{ sub: user.id }, { sign: { expiresIn: '15m' } }", []),
            ("options", "{ sub: user.id }", [("low", True)]),
            ("{ secret: KEY, sign: options }", "{ sub: user.id }", [("low", True)]),
        ):
            with self.subTest(options=options, call=call):
                self.assertEqual(expected, self.found({"src/app.ts": app % (options, call)}))
        plugin_default = hits(self.scan({"src/app.ts": app % ("{ secret: KEY, sign: { expiresIn: '30d' } }", "{ sub: user.id }")}), "PSC-TOKEN-002")
        self.assertIn("30 days", plugin_default[0].message)

    def test_hono(self):
        for body, expected in (
            ("return sign({ sub: user.id }, KEY);", [("high", False)]),
            ("const payload = { sub: user.id };\n  return sign(payload, KEY);", [("high", False)]),
            ("return sign({ sub: user.id, exp: now() + 900 }, KEY);", []),
            ("const payload = { sub: user.id, exp: now() + 900 };\n  return sign(payload, KEY);", []),
            ("const payload = { sub: user.id };\n  payload.exp = now() + 900;\n  return sign(payload, KEY);", []),
            ("return sign(buildClaims(user), KEY);", [("low", True)]),
            ("return sign({ sub: user.id, ...buildClaims(user) }, KEY);", [("low", True)]),
        ):
            with self.subTest(body=body):
                source = f"import {{ sign }} from 'hono/jwt';\nexport async function issue(user) {{\n  {body}\n}}\n"
                self.assertEqual(expected, self.found({"src/t.ts": source}))


class LifetimeTests(_Base):
    def test_days_long_access_token(self):
        result = self.scan({"src/tokens.ts": sign("{ sub: user.id }", "{ expiresIn: '7d' }")})
        found = hits(result, "PSC-TOKEN-002")
        self.assertEqual(1, len(found))
        self.assertEqual(("medium", "high"), (found[0].severity, found[0].confidence))
        self.assertIn("7 days", found[0].message)

    def test_hours_long_access_token_is_a_notice(self):
        result = self.scan({"src/tokens.ts": sign("{ sub: user.id }", "{ expiresIn: '2h' }")})
        found = hits(result, "PSC-TOKEN-002")
        self.assertEqual(1, len(found))
        self.assertEqual("low", found[0].severity)

    def test_short_access_token(self):
        result = self.scan({"src/tokens.ts": sign("{ sub: user.id }", "{ expiresIn: 900 }")})
        self.assertEqual([], hits(result, "PSC-TOKEN-002"))

    def test_env_fallback(self):
        result = self.scan({"src/tokens.ts": sign("{ sub: user.id }", "{ expiresIn: process.env.JWT_TTL || '30d' }")})
        found = hits(result, "PSC-TOKEN-002")
        self.assertEqual(1, len(found))
        self.assertEqual("medium", found[0].confidence)
        self.assertTrue(found[0].assumptions)

    def test_config_property(self):
        result = self.scan({
            "src/config.ts": "export const config = { jwt: { accessTokenTtl: '12h' } };\n",
            "src/tokens.ts": sign("{ sub: user.id }", "{ expiresIn: config.jwt.accessTokenTtl }"),
        })
        found = hits(result, "PSC-TOKEN-002")
        self.assertEqual(1, len(found))
        self.assertIn("12 hours", found[0].message)

    def test_option_parameter_not_guessed(self):
        result = self.scan({
            "src/refresh.ts": sign("{ sub: user.id }", "{ expiresIn: '30d' }", fn="issueRefreshToken"),
            "src/tokens.ts": sign("{ sub: user.id }", "{ expiresIn: options.expiresIn ?? '10m' }"),
        })
        self.assertEqual([], hits(result, "PSC-TOKEN-002"))

    def test_jose_session_within_a_day(self):
        result = self.scan({"lib/session.ts": """
            import { SignJWT } from 'jose';
            const SESSION_TTL_SECONDS = 60 * 60 * 8;
            export async function createSessionToken(userId) {
              return new SignJWT({}).setSubject(userId).setExpirationTime(`${SESSION_TTL_SECONDS}s`).sign(key);
            }
            """})
        self.assertEqual([], hits(result, "PSC-TOKEN-002"))

    def test_jose_session_month(self):
        result = self.scan({"lib/session.ts": """
            import { SignJWT } from 'jose';
            export async function createSessionToken(userId) {
              return new SignJWT({}).setSubject(userId).setExpirationTime('30d').sign(key);
            }
            """})
        found = hits(result, "PSC-TOKEN-002")
        self.assertEqual(1, len(found))
        self.assertIn("Session tokens", found[0].message)

    def test_python_setting(self):
        result = self.scan({"app/core/config.py": """
            from pydantic_settings import BaseSettings

            class Settings(BaseSettings):
                ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 8
            """})
        found = hits(result, "PSC-TOKEN-002")
        self.assertEqual(1, len(found))
        self.assertEqual(5, found[0].location.line)
        self.assertIn("8 days", found[0].message)
        self.assertIn("ACCESS_TOKEN_EXPIRE_MINUTES", found[0].message)

    def test_flask_jwt_extended_never(self):
        result = self.scan({"app/config.py": """
            class Config:
                JWT_ACCESS_TOKEN_EXPIRES = False
            """})
        found = hits(result, "PSC-TOKEN-002")
        self.assertEqual(1, len(found))
        self.assertIn("never expire", found[0].message)
        self.assertEqual("medium", found[0].severity)

    def test_simplejwt_settings(self):
        result = self.scan({"proj/settings.py": """
            from datetime import timedelta
            INSTALLED_APPS = ["rest_framework_simplejwt"]
            SIMPLE_JWT = {
                "ACCESS_TOKEN_LIFETIME": timedelta(hours=6),
                "REFRESH_TOKEN_LIFETIME": timedelta(days=14),
                "ROTATE_REFRESH_TOKENS": True,
                "BLACKLIST_AFTER_ROTATION": True,
            }
            """})
        found = hits(result, "PSC-TOKEN-002")
        self.assertEqual(1, len(found))
        self.assertIn("6 hours", found[0].message)

    def test_nextauth_default_max_age(self):
        result = self.scan({"auth.ts": """
            import NextAuth from 'next-auth';
            export const { auth } = NextAuth({ providers: [], session: { strategy: 'jwt' } });
            """})
        found = hits(result, "PSC-TOKEN-002")
        self.assertEqual(1, len(found))
        self.assertEqual(("low", "low"), (found[0].severity, found[0].confidence))

    def test_nextauth_database_sessions(self):
        result = self.scan({"auth.ts": """
            import NextAuth from 'next-auth';
            import { PrismaAdapter } from '@auth/prisma-adapter';
            export const { auth } = NextAuth({ adapter: PrismaAdapter(prisma), providers: [] });
            """})
        self.assertEqual([], hits(result, "PSC-TOKEN-002"))


REFRESH_JS = """
import jwt from 'jsonwebtoken';
import { Router } from 'express';
const router = Router();
router.post('/auth/refresh', async (req, res) => {
  const payload = jwt.verify(req.body.refreshToken, process.env.REFRESH_SECRET);
  const accessToken = jwt.sign({ sub: payload.sub, role: payload.role }, process.env.JWT_SECRET, { expiresIn: '15m' });
  res.json({ accessToken });
});
export default router;
"""
REFRESH_JS_GOOD = """
import jwt from 'jsonwebtoken';
export async function refreshTokens(presented) {
  const stored = await prisma.refreshToken.findUnique({ where: { token: presented }, include: { user: true } });
  if (!stored || stored.revokedAt || !stored.user.active) throw new Error('invalid');
  await prisma.refreshToken.update({ where: { id: stored.id }, data: { revokedAt: new Date() } });
  const refreshToken = await createRefreshToken(stored.user);
  const accessToken = jwt.sign({ sub: stored.user.id }, process.env.JWT_SECRET, { expiresIn: '10m' });
  return { accessToken, refreshToken };
}
"""


class RefreshTests(_Base):
    def test_refresh_without_rotation_or_lookup(self):
        result = self.scan({"src/routes/auth.ts": REFRESH_JS})
        rotation = hits(result, "PSC-TOKEN-003")
        self.assertEqual(1, len(rotation))
        self.assertIn("without rotating", rotation[0].message)
        recheck = hits(result, "PSC-TOKEN-004")
        self.assertEqual(1, len(recheck))
        self.assertEqual("high", recheck[0].confidence)
        self.assertIn("copies claims", recheck[0].message)

    def test_rotating_refresh_with_account_check(self):
        result = self.scan({"src/auth/refresh.ts": REFRESH_JS_GOOD})
        self.assertEqual([], hits(result, "PSC-TOKEN-003"))
        self.assertEqual([], hits(result, "PSC-TOKEN-004"))

    def test_flask_jwt_extended_refresh(self):
        result = self.scan({"app/auth.py": """
            from flask import Blueprint, jsonify
            from flask_jwt_extended import create_access_token, get_jwt_identity, jwt_required

            bp = Blueprint("auth", __name__)

            @bp.post("/token/refresh")
            @jwt_required(refresh=True)
            def refresh():
                identity = get_jwt_identity()
                return jsonify(access_token=create_access_token(identity=identity))
            """})
        self.assertEqual(1, len(hits(result, "PSC-TOKEN-003")))
        self.assertEqual(1, len(hits(result, "PSC-TOKEN-004")))

    def test_simplejwt_without_rotation(self):
        result = self.scan({"proj/settings.py": """
            from datetime import timedelta
            INSTALLED_APPS = ["rest_framework", "rest_framework_simplejwt"]
            SIMPLE_JWT = {"REFRESH_TOKEN_LIFETIME": timedelta(days=30)}
            """})
        found = hits(result, "PSC-TOKEN-003")
        self.assertEqual(1, len(found))
        self.assertIn("30 days", found[0].message)

    def test_simplejwt_rotation_without_blacklist(self):
        result = self.scan({"proj/settings.py": """
            INSTALLED_APPS = ["rest_framework_simplejwt"]
            SIMPLE_JWT = {"ROTATE_REFRESH_TOKENS": True}
            """})
        found = hits(result, "PSC-TOKEN-003")
        self.assertEqual(1, len(found))
        self.assertIn("blacklist", found[0].message)

    def test_simplejwt_rotation_and_blacklist(self):
        result = self.scan({"proj/settings.py": """
            INSTALLED_APPS = ["rest_framework_simplejwt", "rest_framework_simplejwt.token_blacklist"]
            SIMPLE_JWT = {"ROTATE_REFRESH_TOKENS": True, "BLACKLIST_AFTER_ROTATION": True}
            """})
        self.assertEqual([], hits(result, "PSC-TOKEN-003"))


class RevocationTests(_Base):
    def test_long_lived_tokens_without_revocation(self):
        result = self.scan({"src/tokens.ts": sign("{ sub: user.id }", "{ expiresIn: '7d' }")})
        found = hits(result, "PSC-TOKEN-005")
        self.assertEqual(1, len(found))
        self.assertEqual(("medium", "medium"), (found[0].severity, found[0].confidence))

    def test_token_version_counts_as_revocation(self):
        result = self.scan({
            "src/tokens.ts": sign("{ sub: user.id, ver: user.tokenVersion }", "{ expiresIn: '7d' }"),
        })
        self.assertEqual([], hits(result, "PSC-TOKEN-005"))

    def test_short_lived_tokens(self):
        result = self.scan({"src/tokens.ts": sign("{ sub: user.id }", "{ expiresIn: '10m' }")})
        self.assertEqual([], hits(result, "PSC-TOKEN-005"))

    def test_logout_only_clears_cookie(self):
        result = self.scan({
            "src/tokens.ts": sign("{ sub: user.id }", "{ expiresIn: '1h' }"),
            "src/routes/auth.ts": """
                import { Router } from 'express';
                const router = Router();
                router.post('/auth/logout', (req, res) => {
                  res.clearCookie('token');
                  res.sendStatus(204);
                });
                export default router;
                """,
        })
        found = hits(result, "PSC-TOKEN-005")
        self.assertEqual(1, len(found))
        self.assertEqual("src/routes/auth.ts", found[0].location.path)
        self.assertIn("Logout only deletes the cookie", found[0].message)

    def test_logout_destroys_session(self):
        result = self.scan({"src/routes/auth.ts": """
            import { Router } from 'express';
            const router = Router();
            router.post('/auth/logout', (req, res) => {
              req.session.destroy(() => { res.clearCookie('sid'); res.sendStatus(204); });
            });
            export default router;
            """})
        self.assertEqual([], hits(result, "PSC-TOKEN-005"))

    def test_introspecting_another_issuers_tokens_is_not_revocation(self):
        result = self.scan({
            "src/tokens.ts": sign("{ sub: user.id }", "{ expiresIn: '7d' }"),
            "src/mcp/proxy.ts": "const INTROSPECTION_URL = `${AUTH_SERVER_URL}/oauth/introspect`;\n",
        })
        self.assertEqual(1, len(hits(result, "PSC-TOKEN-005")))

    def test_disabled_blacklist_setting_is_not_revocation(self):
        result = self.scan({
            "src/tokens.ts": sign("{ sub: user.id }", "{ expiresIn: '7d' }"),
            "app/settings.py": 'SIMPLE_JWT_EXTRA = {"BLACKLIST_AFTER_ROTATION": False}\n',
        })
        self.assertEqual(1, len(hits(result, "PSC-TOKEN-005")))

    def test_one_path_without_lookup_makes_revocation_matter(self):
        session_or_token = """
            import jwt from 'jsonwebtoken';
            export async function requireAuth(req, res, next) {
              if (req.session?.userId) {
                req.user = await prisma.user.findUnique({ where: { id: req.session.userId } });
                return next();
              }
              const claims = jwt.verify(req.headers.authorization.slice(7), process.env.JWT_SECRET);
              req.user = { id: claims.sub, role: claims.role };
              next();
            }
            """
        result = self.scan({"src/tokens.ts": sign("{ sub: user.id }", "{ expiresIn: '7d' }"),
                            "src/middleware/auth.ts": session_or_token})
        self.assertEqual("medium", hits(result, "PSC-TOKEN-005")[0].confidence)

    def test_edge_gate_that_discards_the_result_does_not_count(self):
        result = self.scan({
            "lib/session.ts": """
                import { SignJWT, jwtVerify } from 'jose';
                export async function createSession(userId) {
                  return new SignJWT({}).setSubject(userId).setExpirationTime('7d').sign(key);
                }
                export async function auth() {
                  const { payload } = await jwtVerify(cookies().get('s')?.value, key);
                  return prisma.user.findUnique({ where: { id: payload.sub } });
                }
                """,
            "middleware.ts": """
                import { jwtVerify } from 'jose';
                export async function middleware(request) {
                  try {
                    await jwtVerify(request.cookies.get('s')?.value, key);
                    return NextResponse.next();
                  } catch {
                    return NextResponse.redirect(new URL('/login', request.url));
                  }
                }
                """,
        })
        self.assertEqual("low", hits(result, "PSC-TOKEN-005")[0].confidence)


VERIFY_ONLY = """
import jwt from 'jsonwebtoken';
export function requireAuth(req, res, next) {
  req.user = jwt.verify(req.headers.authorization.slice(7), process.env.JWT_SECRET, { algorithms: ['HS256'] });
  next();
}
"""
VERIFY_AND_CHECK = """
import jwt from 'jsonwebtoken';
export async function requireAuth(req, res, next) {
  const claims = jwt.verify(req.headers.authorization.slice(7), process.env.JWT_SECRET, { algorithms: ['HS256'] });
  const user = await prisma.user.findUnique({ where: { id: claims.sub } });
  if (!user || !user.active) return res.sendStatus(401);
  req.user = user;
  next();
}
"""
DEACTIVATE = """
import { Router } from 'express';
const router = Router();
router.post('/admin/users/:id/deactivate', async (req, res) => {
  await prisma.user.update({ where: { id: req.params.id }, data: { active: false } });
  res.sendStatus(204);
});
export default router;
"""


class OffboardingTests(_Base):
    def test_deactivation_without_revocation(self):
        result = self.scan({"src/middleware/auth.ts": VERIFY_ONLY, "src/routes/admin.ts": DEACTIVATE,
                            "src/tokens.ts": sign("{ sub: user.id }", "{ expiresIn: '7d' }")})
        found = hits(result, "PSC-TOKEN-006")
        self.assertEqual(1, len(found))
        self.assertEqual("src/routes/admin.ts", found[0].location.path)
        self.assertIn("up to 7 days", found[0].message)

    def test_deactivation_revokes_sessions(self):
        revoking = DEACTIVATE.replace(
            "res.sendStatus(204);", "await prisma.session.deleteMany({ where: { userId: req.params.id } });\n  res.sendStatus(204);", 1)
        result = self.scan({"src/middleware/auth.ts": VERIFY_ONLY, "src/routes/admin.ts": revoking})
        self.assertEqual([], hits(result, "PSC-TOKEN-006"))

    def test_requests_recheck_account_status(self):
        result = self.scan({"src/middleware/auth.ts": VERIFY_AND_CHECK, "src/routes/admin.ts": DEACTIVATE})
        self.assertEqual([], hits(result, "PSC-TOKEN-006"))

    def test_records_a_user_owns_are_not_the_account(self):
        def scan(statement):
            routes = DEACTIVATE.replace("prisma.user.update({ where: { id: req.params.id }, data: { active: false } })", statement)
            return hits(self.scan({"src/middleware/auth.ts": VERIFY_ONLY, "src/routes/admin.ts": routes}), "PSC-TOKEN-006")
        for statement in ("prisma.account.delete({ where: { id: req.params.id, userId: req.user.id } })",
                          "prisma.profile.update({ where: { userId: req.user.id }, data: { archived: true } })"):
            with self.subTest(statement):
                self.assertEqual([], scan(statement))
        for statement in ("prisma.account.delete({ where: { id: req.params.id } })",
                          "prisma.user.delete({ where: { id: req.params.id, ownerId: req.user.id } })",
                          "prisma.profile.update({ where: { id: req.params.id }, data: { disabled: true } })"):
            with self.subTest(statement):
                self.assertEqual(1, len(scan(statement)))

    def test_no_sessions_or_tokens_to_outlive(self):
        self.assertEqual([], hits(self.scan({"src/routes/admin.ts": DEACTIVATE}), "PSC-TOKEN-006"))
        with_sessions = self.scan({"package.json": '{"dependencies": {"express": "^4.19.0", "express-session": "^1.18.0"}}',
                                   "src/routes/admin.ts": DEACTIVATE})
        self.assertEqual(1, len(hits(with_sessions, "PSC-TOKEN-006")))

    def test_python_recheck(self):
        result = self.scan({
            "app/deps.py": """
                import jwt

                def get_current_user(token, db):
                    claims = jwt.decode(token, KEY, algorithms=["HS256"])
                    user = db.get(User, claims["sub"])
                    if user is None or not user.is_active:
                        raise Unauthorized()
                    return user
                """,
            "app/admin.py": """
                def deactivate(user_id, db):
                    user = db.get(User, user_id)
                    user.is_active = False
                    db.commit()
                """,
        })
        self.assertEqual([], hits(result, "PSC-TOKEN-006"))

    def test_raw_sql_profiles_lookup_narrows_token_002_and_005(self):
        result = self.scan({
            "src/auth.ts": """
                import jwt from 'jsonwebtoken';
                export function signAccess(userId: string) {
                  return jwt.sign({ sub: userId }, process.env.JWT_SECRET, { expiresIn: '7d' });
                }
                export async function requireAuth(req, res, next) {
                  const payload = jwt.verify(req.headers.authorization, process.env.JWT_SECRET);
                  const row = await pool.query('select id, deleted_at from public.profiles where id = $1', [payload.sub]);
                  if (!row.rows[0] || row.rows[0].deleted_at) return res.sendStatus(401);
                  req.user = row.rows[0];
                  next();
                }
                """,
        })
        t2 = hits(result, "PSC-TOKEN-002")
        self.assertEqual(1, len(t2))
        self.assertIn("deactivated accounts", t2[0].message)
        t5 = hits(result, "PSC-TOKEN-005")
        self.assertEqual(1, len(t5))
        self.assertIn("Requests re-check account status", t5[0].message)
        self.assertTrue(any("per-request account status lookup" in e for e in t5[0].evidence))

    def test_python_raw_sql_accounts_lookup_detected(self):
        result = self.scan({
            "app/auth.py": """
                from datetime import datetime, timedelta
                import jwt

                def issue(user_id):
                    return jwt.encode({"sub": user_id, "exp": datetime.utcnow() + timedelta(days=7)}, SECRET)

                def get_current_user(token, cur):
                    claims = jwt.decode(token, SECRET, algorithms=["HS256"])
                    cur.execute("SELECT id, is_active FROM accounts WHERE id = %s", (claims["sub"],))
                    row = cur.fetchone()
                    if not row or not row["is_active"]:
                        raise PermissionError()
                    return row
                """,
        })
        t5 = hits(result, "PSC-TOKEN-005")
        self.assertEqual(1, len(t5))
        self.assertIn("Requests re-check account status", t5[0].message)


class WholeRecordTests(_Base):
    def test_db_record_signed(self):
        result = self.scan({"src/tokens.ts": """
            import jwt from 'jsonwebtoken';
            export async function login(email) {
              const user = await prisma.user.findUnique({ where: { email } });
              return jwt.sign(user, process.env.JWT_SECRET, { expiresIn: '15m' });
            }
            """})
        found = hits(result, "PSC-TOKEN-007")
        self.assertEqual(1, len(found))
        self.assertEqual("high", found[0].confidence)

    def test_spread_record(self):
        result = self.scan({"src/tokens.ts": sign("{ ...user, iat: 1 }")})
        self.assertEqual(1, len(hits(result, "PSC-TOKEN-007")))

    def test_python_dict_of_model(self):
        result = self.scan({"app/auth.py": """
            from datetime import datetime, timedelta
            import jwt

            def create_token(user):
                return jwt.encode({**user.__dict__, "exp": datetime.utcnow() + timedelta(minutes=5)}, KEY)
            """})
        self.assertEqual(1, len(hits(result, "PSC-TOKEN-007")))

    def test_minimal_claims(self):
        result = self.scan({"src/tokens.ts": sign("{ sub: user.id, orgId: user.orgId }")})
        self.assertEqual([], hits(result, "PSC-TOKEN-007"))


GROUPS = """
import { ConfidentialClientApplication } from '@azure/msal-node';
export function isFinanceAdmin(claims) {
  return claims.groups.includes(process.env.FINANCE_ADMINS_GROUP);
}
"""


class GroupOverageTests(_Base):
    def test_groups_claim_without_overage(self):
        found = hits(self.scan({"src/authz.ts": GROUPS}), "PSC-TOKEN-008")
        self.assertEqual(1, len(found))
        self.assertIn("200 groups", found[0].message)

    def test_overage_handled(self):
        handled = GROUPS + "export const hasOverage = (c) => Boolean(c._claim_names?.groups);\n"
        self.assertEqual([], hits(self.scan({"src/authz.ts": handled}), "PSC-TOKEN-008"))

    def test_django_groups_are_the_apps_own(self):
        msal = {"app/mail.py": "import msal\n"}
        for line, reported in (
            ("request.user.groups.filter(name='finance').exists()", False), ("user.groups.values_list('name', flat=True)", False),
            ("user.groups.all()", False), ("claims['groups']", True), ("user.groups", True), ("claims.get('groups', [])", True)):
            with self.subTest(line=line):
                files = {**msal, "app/views.py": f"def check(request, user, claims):\n    return {line}\n"}
                self.assertEqual(reported, bool(hits(self.scan(files), "PSC-TOKEN-008")))
        array = GROUPS.replace("claims.groups.includes(process.env.FINANCE_ADMINS_GROUP)", "user.groups.filter((g) => g === ADMINS).length > 0")
        self.assertEqual(1, len(hits(self.scan({"src/authz.ts": array}), "PSC-TOKEN-008")))
        adfs = hits(self.scan({"app/settings.py": "INSTALLED_APPS = ['django_auth_adfs']\n",
                               "app/views.py": "def check(user):\n    return user.groups.filter(name='finance').exists()\n"}), "PSC-TOKEN-008")
        self.assertEqual([("medium", True)], [(f.confidence, bool(f.assumptions)) for f in adfs])

    def test_not_entra(self):
        plain = GROUPS.replace("import { ConfidentialClientApplication } from '@azure/msal-node';\n", "")
        self.assertEqual([], hits(self.scan({"src/authz.ts": plain}), "PSC-TOKEN-008"))


class ScopeTests(_Base):
    def test_full_gmail_scope(self):
        found = hits(self.scan({"src/google.ts": "export const SCOPES = ['https://mail.google.com/'];\n"}), "PSC-TOKEN-009")
        self.assertEqual(1, len(found))
        self.assertIn("gmail.readonly", found[0].message)

    def test_narrow_gmail_scope(self):
        narrow = "export const SCOPES = ['https://www.googleapis.com/auth/gmail.readonly'];\n"
        self.assertEqual([], hits(self.scan({"src/google.ts": narrow}), "PSC-TOKEN-009"))

    def test_github_repo_scope(self):
        found = hits(self.scan({"src/github.ts": """
            import GitHub from 'next-auth/providers/github';
            export const provider = GitHub({ authorization: { params: { scope: 'read:user repo' } } });
            """}), "PSC-TOKEN-009")
        self.assertEqual(1, len(found))
        self.assertEqual("medium", found[0].confidence)

    def test_graph_readwrite_all(self):
        found = hits(self.scan({"app/graph.py": 'SCOPES = ["Files.ReadWrite.All"]\n'}), "PSC-TOKEN-009")
        self.assertEqual(1, len(found))


class RevocationShapes(unittest.TestCase):
    """Revocation written as a deny-list lookup, a cut-off time, or a revoked session counts."""

    ISSUE = """
import jwt from "jsonwebtoken";
import express from "express";
import { db } from "./db";
const app = express();
export function issue(user) {
  return jwt.sign({ sub: user.id, jti: crypto.randomUUID() }, process.env.JWT_SECRET, { expiresIn: "7d" });
}
"""
    SHAPES = {
        "deny-list set": """
const revoked = new Set();
export function verify(token) {
  const payload = jwt.verify(token, process.env.JWT_SECRET);
  if (revoked.has(payload.jti)) throw new Error("revoked");
  return payload;
}
app.post("/logout", (req, res) => { revoked.add(req.auth.jti); res.clearCookie("token"); res.status(204).end(); });
""",
        "deny-list table": """
export async function verify(token) {
  const payload = jwt.verify(token, process.env.JWT_SECRET);
  if (await db.revokedToken.findUnique({ where: { jti: payload.jti } })) throw new Error("revoked");
  return payload;
}
app.post("/logout", async (req, res) => {
  await db.revokedToken.create({ data: { jti: req.auth.jti } });
  res.clearCookie("token");
  res.status(204).end();
});
""",
        "cut-off time": """
export async function verify(token) {
  const payload = jwt.verify(token, process.env.JWT_SECRET);
  const user = await db.user.findUnique({ where: { id: payload.sub } });
  if (!user || payload.iat * 1000 < user.passwordChangedAt.getTime()) throw new Error("expired");
  return payload;
}
app.post("/logout", async (req, res) => {
  await db.user.update({ where: { id: req.auth.sub }, data: { passwordChangedAt: new Date() } });
  res.clearCookie("token");
  res.status(204).end();
});
""",
        "redis key": """
export async function verify(token) {
  const payload = jwt.verify(token, process.env.JWT_SECRET);
  if (await redis.exists(`revoked:${payload.jti}`)) throw new Error("revoked");
  return payload;
}
app.post("/logout", async (req, res) => {
  await redis.setex(`revoked:${req.auth.jti}`, 604800, "1");
  res.clearCookie("token");
  res.status(204).end();
});
""",
        "session repository": """
app.post("/logout", async (req, res) => {
  await sessionRepository.delete(req.auth.sid);
  res.clearCookie("token");
  res.status(204).end();
});
""",
    }

    def scan(self, code):
        result = scan_files({"src/auth.ts": self.ISSUE + code, "package.json": '{"dependencies": {"jsonwebtoken": "9.0.2"}}'})
        self.addCleanup(shutil.rmtree, result.root, True)
        return result

    def test_revocation_is_found(self):
        for shape, code in self.SHAPES.items():
            with self.subTest(shape=shape):
                result = self.scan(code)
                self.assertEqual([], hits(result, "PSC-TOKEN-005"))
                lifetime = hits(result, "PSC-TOKEN-002")
                self.assertEqual(1, len(lifetime))
                self.assertIn("able to revoke a token", lifetime[0].message)
                self.assertNotIn("cannot be withdrawn", lifetime[0].message)

    # Words that look like revocation but end no token (found scanning open-source apps).
    NOT_REVOCATION = {
        "blob URL": ("src/auth.ts", "export function download(blob) { const url = URL.createObjectURL(blob); URL.revokeObjectURL(url); }\n"),
        "ORM row delete": ("app/notes.py", "async def remove(session, note):\n    await session.delete(note)\n    await session.commit()\n"),
        "IP block-list": ("src/auth.ts", "const blacklist = new Set(process.env.BLOCKED_IPS?.split(','));\n"
                                         "export function allowed(ip) { return !blacklist.has(ip); }\n"),
        "share revoked": ("src/auth.ts", "export async function revokeShare(id) {\n"
                                         "  const revoked = await db.share.update({ where: { id }, data: { revoked_at: new Date() } });\n"
                                         "  return revoked;\n}\n"),
        "grant revoke": ("app/grants.py", "class Grants:\n    def revoke(self, index):\n        \"\"\"Revoke (forget) one grant.\"\"\"\n"
                                          "        return self.items.pop(index)\n"),
        "generated route": ("src/routeTree.gen.ts", "const SharedTokenRoute = SharedTokenRouteImport.update({ id: '/shared/$token' });\n"),
        "browser store": ("web/src/stores/auth.ts", "export const useAuth = create((set) => ({ sessionVersion: 0, "
                                                    "logout: () => set((s) => ({ sessionVersion: s.sessionVersion + 1 })) }));\n"),
        "iat in the future": ("src/check.ts", "export function check(p) { if (p.iat > Date.now() / 1000) throw new Error('invalid token'); }\n"),
        "iat age": ("src/check.ts", "export function check(p) { if (now - p.iat > MAX_AGE) return { valid: false }; }\n"),
        "API keys": ("src/keys.ts", "export const live = (apiTokens) => apiTokens.filter((token) => !token.revokedAt);\n"),
        "checkout session": ("src/pay.ts", "export const cancel = (id) => checkoutSessionService.remove(id);\n"),
        "reset token": ("src/reset.ts", "export const done = (id) => db.passwordResetToken.delete({ where: { id } });\n"),
        "chat session": ("src/chat.ts", "export const clear = (userId) => db.chatSession.deleteMany({ where: { userId } });\n"),
        "google token": ("src/google.ts", "export const unlink = (t) => oauth2Client.revokeToken(googleToken);\n"),
        "personal access token": ("src/pat.ts", "export async function find(hash) {\n"
                                                "  const token = await db.personalAccessToken.findUnique({ where: { hash } });\n"
                                                "  if (!token || token.revokedAt) return null;\n  return token;\n}\n"),
        "certificate list": ("src/tls.ts", "export const ok = (crl, cert) => !crl.isRevoked(cert.serialNumber);\n"),
        "error table": ("src/errors.ts", "export const Errors = { REVOKED_TOKEN: 'revoked_token', EXPIRED: 'expired' };\n"),
        "text tokenizer": ("src/nlp.ts", "export function clean(tokens, stop) { tokens.remove(stop); return tokens; }\n"),
        "stop words": ("src/nlp.ts", "export const keep = (token) => !stopwordBlacklist.has(token);\n"),
        "API key parameter": ("src/pat.ts", "export function isLive(token: ApiToken) {\n  return !token.revokedAt;\n}\n"),
        "API key row": ("src/pat.ts", "export async function find(hash) {\n"
                                      "  const [token] = await db.select().from(apiTokens).where(eq(apiTokens.hash, hash));\n"
                                      "  if (token.revokedAt) return null;\n  return token;\n}\n"),
        "API keys in a loop": ("src/pat.ts", "export function live(apiTokens) {\n  const out = [];\n  for (const token of apiTokens) {\n"
                                             "    if (!token.revokedAt) out.push(token);\n  }\n  return out;\n}\n"),
        "invitations": ("src/inv.ts", "export const rows = (inviteTokens) =>\n  inviteTokens.map((token) => ({\n"
                                      "    id: token.id,\n    revoked: !!token.revokedAt,\n  }));\n"),
        "checkout on one line": ("src/pay.ts", "export const paid = async (id) => { const session = await stripe.checkout.sessions.retrieve(id); "
                                               "return !session.revoked; };\n"),
        "training session": ("src/gym.ts", "export async function open(id) {\n"
                                           "  const session = await db.trainingSession.findUnique({ where: { id } });\n"
                                           "  return !session.revokedAt;\n}\n"),
    }

    # Code that may end a token but names none: no reason to say that nothing can, nor to say that something can.
    MAY_REVOKE = {
        "SQL": "const gone = (token) => db.query('SELECT 1 FROM blacklist WHERE token = $1', [token]);\n",
        "by index": "export function verify(token) { if (blacklist[token]) throw new Error('revoked'); }\n",
        "from a header": "export const gone = (req) => blacklist.includes(req.headers.authorization.split(' ')[1]);\n",
        "other names": "export const gone = (raw) => blacklist.check(raw);\n",
        "key function": "export const gone = (token) => cache.has(blacklistKey(token));\n",
        "method of a session": "app.post('/logout', async (req, res) => { await req.session.revoke(); res.end(); });\n",
        "method of a token": "app.post('/logout', async (req, res) => { await refreshToken.revoke(); res.end(); });\n",
        "by user": "app.post('/logout', async (req, res) => { await authService.revokeAllForUser(req.user.id); res.end(); });\n",
        "by the user's e-mail": "app.post('/logout', async (req, res) => { await revokeAccess(req.user.email); res.end(); });\n",
        "session map": "app.post('/logout', (req, res) => { activeSessions.delete(req.user.id); res.end(); });\n",
        "next to another token": ("export class Auth {\n  csrf(csrfToken) { return csrfToken; }\n"
                                  "  async end(sid) {\n    await this.session.delete(sid);\n  }\n}\n"),
    }

    def test_code_that_may_revoke(self):
        for shape, code in self.MAY_REVOKE.items():
            with self.subTest(shape=shape):
                result = self.scan(code)
                self.assertEqual([], hits(result, "PSC-TOKEN-005"))
                self.assertIn("cannot be withdrawn", hits(result, "PSC-TOKEN-002")[0].message)

    # Deny-lists and revocation checks written in other common ways.
    DENY_LISTS = {
        "set": "const blacklist = new Set();\nexport function verify(token) { if (blacklist.has(token)) throw new Error('revoked'); }\n",
        "redis key": "export async function verify(token) { if (await redis.get(`blacklist:${token}`)) throw new Error('revoked'); }\n",
        "model": "export async function verify(token) { if (await Blacklist.findOne({ token })) throw new Error('revoked'); }\n",
        "over several lines": ("export async function verify(token) {\n  const hit = await prisma.blacklist.findFirst({\n"
                               "    where: { token },\n  });\n  if (hit) throw new Error('revoked');\n}\n"),
        "deny-list method": "export function verify(decoded) { if (denylist.isDenied(decoded.jti)) throw new Error('revoked'); }\n",
        "revoke at logout": "app.post('/logout', async (req, res) => { await revoke(req.token); res.status(204).end(); });\n",
        "version from verifyToken": ("export async function check(raw, user) { const p = verifyToken(raw); "
                                     "if (p.tokenVersion !== user.tokenVersion) throw new Error('revoked'); }\n"),
        "isRevoked": "export async function verify(token) { if (await isRevoked(token)) throw new Error('revoked'); }\n",
    }

    def test_deny_lists(self):
        for shape, code in self.DENY_LISTS.items():
            with self.subTest(shape=shape):
                self.assertEqual([], hits(self.scan(code), "PSC-TOKEN-005"))

    def test_flask_jwt_extended_blocklist(self):
        code = ("from flask_jwt_extended import JWTManager\njwt = JWTManager()\nBLOCKLIST = set()\n\n"
                "@jwt.token_in_blocklist_loader\ndef check(jwt_header, jwt_payload):\n    return jwt_payload[\"jti\"] in BLOCKLIST\n")
        result = scan_files({"src/auth.ts": self.ISSUE, "app/blocklist.py": code,
                             "package.json": '{"dependencies": {"jsonwebtoken": "9.0.2"}}'})
        self.addCleanup(shutil.rmtree, result.root, True)
        self.assertEqual([], hits(result, "PSC-TOKEN-005"))

    def test_server_code_in_client_looking_folders(self):
        check = "export async function check(p, user) { if (p.tokenVersion !== user.tokenVersion) throw new Error('revoked'); }\n"
        for path in ("src/server/stores/check.ts", "frontend/app/api/me/route.ts"):
            with self.subTest(path=path):
                result = scan_files({"src/auth.ts": self.ISSUE, path: check,
                                     "package.json": '{"dependencies": {"jsonwebtoken": "9.0.2"}}'})
                self.addCleanup(shutil.rmtree, result.root, True)
                self.assertEqual([], hits(result, "PSC-TOKEN-005"))

    def test_revocation_is_cited(self):
        lifetime = hits(self.scan(self.SHAPES["deny-list table"]), "PSC-TOKEN-002")[0]
        self.assertEqual("medium", lifetime.confidence)
        self.assertTrue(any(e.startswith("revocation: src/auth.ts:") for e in lifetime.evidence))
        self.assertIn("Assumes that token verification consults this check.", lifetime.assumptions)

    def test_logout_words_in_a_string(self):
        for logout in ('app.post("/logout", (req, res) => { res.clearCookie("token"); res.json({ message: "Session revoked" }); });\n',
                       'app.post("/logout", (req, res) => { res.clearCookie("token"); res.json({ revoked: true }); });\n',
                       'app.post("/logout", (req, res) => { res.clearCookie("token"); const revoked = true; res.json({ revoked }); });\n',
                       'app.post("/logout", async (req, res) => { await redis.expire("stats", 60); res.clearCookie("token"); res.end(); });\n'):
            with self.subTest(logout=logout):
                found = hits(self.scan(logout), "PSC-TOKEN-005")
                self.assertEqual(1, len(found))
                self.assertIn("Logout only deletes the cookie", found[0].message)

    def test_logout_that_ends_the_session(self):
        for work in ("await redis.del(key);", "await redis.del(`sess:${req.user.id}`);", "await revoke(req.user.id);",
                     "res.json(await revokeSession(req.user.sid));", "res.json(await db.session.delete({ where: { id: req.sid } }));"):
            with self.subTest(work=work):
                logout = f'app.post("/logout", async (req, res) => {{ res.clearCookie("token"); {work} }});\n'
                self.assertNotIn("Logout only deletes the cookie", " ".join(f.message for f in hits(self.scan(logout), "PSC-TOKEN-005")))

    def test_logout_that_revokes_in_sql(self):
        for logout in ('app.post("/logout", async (req, res) => {\n'
                       '  await pool.query("UPDATE users SET token_version = token_version + 1 WHERE id = $1", [req.user.id]);\n'
                       '  res.clearCookie("token");\n  res.json({ ok: true });\n});\n',
                       'app.post("/logout", async (req, res) => {\n'
                       '  await pool.query("INSERT INTO token_blacklist (token) VALUES ($1)", [req.token]);\n'
                       '  res.clearCookie("token");\n  res.end();\n});\n',
                       'app.post("/logout", async (req, res) => {\n  await db.collection("blacklist").insertOne({ token: req.token });\n'
                       '  res.clearCookie("token");\n  res.end();\n});\n'):
            with self.subTest(logout=logout):
                self.assertEqual([], hits(self.scan(logout), "PSC-TOKEN-005"))

    def test_evidence_is_redacted_before_it_is_cut(self):
        secret = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc" * 3
        code = ("export async function verify(token) {\n"
                f"  if (await db.revokedToken.findUnique({{ where: {{ jti: token.jti }} }}) || '{secret}') throw new Error('revoked');\n}}\n")
        lifetime = hits(self.scan(code), "PSC-TOKEN-002")[0]
        cited = next(e for e in lifetime.evidence if e.startswith("revocation:"))
        self.assertNotIn("sk_live_4eC3", cited)

    def test_a_long_line_is_read_in_linear_time(self):
        import time
        # A pattern that grows with the cube of the line took 8 s on 4.5 KB of this, and about 1 s on this 3 KB.
        line = "iat < x; " * 350
        started = time.monotonic()
        tokens._TOKEN_REVOCATION.search(line)
        self.assertLess(time.monotonic() - started, 0.2)
        files = {"src/auth.ts": self.ISSUE, "app/page.py": f"SCRIPT = '{line}'\n" * 3,
                 "package.json": '{"dependencies": {"jsonwebtoken": "9.0.2"}}'}
        started = time.monotonic()
        result = scan_files(files)
        self.addCleanup(shutil.rmtree, result.root, True)
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(1, len(hits(result, "PSC-TOKEN-002")))  # which reads `_revocable`

    def test_lookalikes_are_not_revocation(self):
        for shape, (path, code) in self.NOT_REVOCATION.items():
            with self.subTest(shape=shape):
                files = {"src/auth.ts": self.ISSUE, "package.json": '{"dependencies": {"jsonwebtoken": "9.0.2"}}'}
                files[path] = files.get(path, "") + code
                result = scan_files(files)
                self.addCleanup(shutil.rmtree, result.root, True)
                self.assertEqual(1, len(hits(result, "PSC-TOKEN-005")))
                self.assertNotIn("able to revoke a token", hits(result, "PSC-TOKEN-002")[0].message)

    def test_logout_that_only_clears_the_cookie(self):
        code = ('app.post("/logout", (req, res) => { res.clearCookie("token"); res.status(204).end(); });\n')
        result = self.scan(code)
        self.assertEqual(1, len(hits(result, "PSC-TOKEN-005")))
        self.assertIn("cannot be withdrawn", hits(result, "PSC-TOKEN-002")[0].message)


if __name__ == "__main__":
    unittest.main()
