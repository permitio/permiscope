import pathlib
import shutil
import textwrap
import unittest
from unittest import mock

from tests.helpers import hits, scan_files

from permiscope import rules, standards

AUTH_TS = """
import jwt from 'jsonwebtoken';
export function requireAuth(req, res, next) {
  const token = (req.headers.authorization || '').slice(7);
  req.user = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'], audience: 'api', issuer: 'acme' });
  next();
}
"""

LOGIN_APP = """
import express from 'express';
import { prisma } from './db';
import { requireAuth } from './auth';
const app = express();
app.post('/auth/login', async (req, res) => {
  const user = await prisma.user.findUnique({ where: { email: req.body.email } });
  res.json({ ok: !!user });
});
app.get('/api/me', requireAuth, (req, res) => res.json(req.user));
"""

CASES = [
    # (rule, files, expect_hit, source line must contain)
    ("PSC-AUTHN-001", {"src/auth.ts": """
        import jwt from 'jsonwebtoken';
        export function optionalAuth(req, res, next) {
          const token = (req.headers.authorization || '').slice(7);
          if (token) req.user = jwt.decode(token);
          next();
        }
        """}, True, "jwt.decode(token)"),
    ("PSC-AUTHN-001", {"src/auth.ts": """
        import jwt from 'jsonwebtoken';
        export function requireAuth(req, res, next) {
          const token = (req.headers.authorization || '').slice(7);
          const header = jwt.decode(token, { complete: true })?.header;
          req.user = jwt.verify(token, keyFor(header.kid), { algorithms: ['RS256'], audience: 'api', issuer: 'acme' });
          next();
        }
        """}, False, ""),
    ("PSC-AUTHN-001", {"app/auth.py": """
        import jwt
        def current_user(token):
            claims = jwt.decode(token, options={"verify_signature": False})
            return claims["sub"]
        """}, True, "verify_signature"),
    ("PSC-AUTHN-001", {"app/auth.py": """
        import jwt
        def current_user(token):
            return jwt.decode(token, KEY, algorithms=["HS256"], audience="api")["sub"]
        """}, False, ""),
    ("PSC-AUTHN-001", {"app/logout.py": """
        import jwt
        def backchannel_logout(logout_token):
            unverified = jwt.decode(logout_token, options={"verify_signature": False})
            provider = providers[unverified.get("iss")]
            claims = jwt.decode(logout_token, provider.key, algorithms=["RS256"], audience=provider.client_id)
            return claims["sid"]
        """, "src/lib/jwt.ts": """
        import jwt from 'jsonwebtoken';
        export function createToken(id) {
          const token = jwt.sign({ id }, SECRET, { expiresIn: '1h' });
          const decoded = jwt.decode(token);
          return { token, expiresAt: decoded.exp };
        }
        """}, False, ""),
    ("PSC-AUTHN-001", {"app/sso.py": """
        import jwt
        def sso_login(id_token):
            claims = jwt.decode(id_token, KEY, algorithms=["RS256"], options={"verify_signature": False})
            return claims["email"]
        """}, True, "verify_signature"),
    ("PSC-AUTHN-001", {"src/refresh.ts": """
        import jwt from 'jsonwebtoken';
        export function refresh(req, res) {
          const payload = jwt.decode(req.body.refreshToken);
          res.json({ token: jwt.sign({ id: payload.id }, process.env.JWT_SECRET, { expiresIn: '15m' }) });
        }
        """}, True, "jwt.decode(req.body.refreshToken)"),
    ("PSC-AUTHN-001", {"src/routes.js": """
        const jwt = require('jsonwebtoken');
        module.exports = (app) => {
          app.post('/login', (req, res) => {
            res.json({ token: jwt.sign({ id: 1 }, process.env.S, { expiresIn: '1h' }) });
          });
          app.get('/admin', (req, res) => {
            const token = bearer(req);
            res.json(jwt.verify(token, process.env.S, { algorithms: ['HS256'] }));
          });
          app.get('/me', (req, res) => {
            const token = bearer(req);
            res.json(jwt.decode(token));
          });
        };
        """}, True, "res.json(jwt.decode(token))"),
    ("PSC-AUTHN-001", {"src/password.ts": """
        import argon2 from 'argon2';
        import jwt from 'jsonwebtoken';
        export async function change(req, res) {
          const user = jwt.decode(req.headers.authorization);
          if (!await argon2.verify(user.hash, req.body.password)) return res.status(401).end();
          res.json(user);
        }
        """}, True, "jwt.decode(req.headers.authorization)"),
    ("PSC-AUTHN-001", {"src/keys.ts": """
        import jwt from 'jsonwebtoken';
        export const kidOf = (token) => jwt.decode(token, { complete: true })?.header.kid;
        export function issuer(token) {
          const { header } = jwt.decode(token, { complete: true });
          return header.kid;
        }
        export function keyFor(token) {
          const decoded = jwt.decode(token, { complete: true });
          if (!decoded) throw new Error('bad token');
          return jwks.get(decoded.header.kid);
        }
        export function authenticate(req, res, next) {
          const token = bearer(req);
          const { header } = jwt.decode(token, { complete: true });
          const peek = jwt.decode(token);
          jwks.getSigningKey(header.kid, (err, key) => {
            jwt.verify(token, key, { algorithms: ['RS256'] }, (e, claims) => { req.user = claims; next(); });
          });
        }
        export async function viaHelper(req) {
          const token = bearer(req);
          await verifyAccessToken(token);
          return jwt.decode(token);
        }
        """}, False, ""),
    ("PSC-AUTHN-001", {"src/auth.js": """
        const { decode } = require('jsonwebtoken');
        function auth(req, res, next) {
          req.user = decode(bearer(req));
          next();
        }
        """}, True, "decode(bearer(req))"),
    ("PSC-AUTHN-001", {"src/auth.ts": """
        import { decode as readToken } from 'jsonwebtoken';
        export const auth = (req, res, next) => { req.user = readToken(bearer(req)); next(); };
        """}, True, "readToken(bearer(req))"),
    ("PSC-AUTHN-001", {"src/auth.ts": """
        import JsonWebToken from 'jsonwebtoken';
        export const auth = (req, res, next) => { req.user = JsonWebToken.decode(bearer(req)); next(); };
        """}, True, "JsonWebToken.decode"),
    ("PSC-AUTHN-001", {"src/auth.js": """
        const { jwtDecode } = require('jwt-decode');
        function auth(req, res, next) {
          req.user = jwtDecode(bearer(req));
          next();
        }
        """}, True, "req.user = jwtDecode"),
    ("PSC-AUTHN-001", {"src/session.ts": """
        import { jwtDecode } from 'jwt-decode';
        export const expired = (token) => jwtDecode(token).exp * 1000 < Date.now();
        """, "src/user.tsx": """
        'use client';
        import jwt_decode from 'jwt-decode';
        export function useUser(session) { session.user = jwt_decode(session.token); return session.user; }
        """, "src/html.js": """
        const { decode } = require('he');
        function show(req) { req.user = decode(req.body.name); }
        """}, False, ""),
    ("PSC-AUTHN-001", {"app/auth.py": """
        from jwt import decode
        def current_user(token):
            return decode(token, options={"verify_signature": False})
        """}, True, "verify_signature"),
    ("PSC-AUTHN-001", {"app/auth.py": """
        import jwt as pyjwt
        OPTIONS = {"verify_signature": False}
        def current_user(token):
            return pyjwt.decode(token, options=OPTIONS)
        """}, True, "options=OPTIONS"),
    ("PSC-AUTHN-001", {"app/auth.py": """
        import jwt as pyjwt
        def current_user(token):
            options = {"verify_signature": False}
            unverified = pyjwt.decode(token, options=options)
            return pyjwt.decode(token, keys[unverified["iss"]], algorithms=["RS256"], audience="api")
        """}, False, ""),
    ("PSC-AUTHN-001", {"app/auth.py": """
        from jose import jwt as jose_jwt
        def current_user(token):
            return jose_jwt.get_unverified_claims(token)
        """}, True, "get_unverified_claims"),
    ("PSC-AUTHN-001", {"app/auth.py": """
        from jose import jwt as jose_jwt
        def current_user(token):
            issuer = jose_jwt.get_unverified_claims(token)["iss"]
            return jose_jwt.decode(token, KEYS[issuer], algorithms=["RS256"], audience="api")
        """}, False, ""),
    ("PSC-AUTHN-001", {"app/auth.py": """
        import jwt
        def current_user(token):
            return jwt.decode(token, KEY, verify=False)["sub"]
        """}, True, "verify=False"),
    ("PSC-AUTHN-001", {"app/auth.py": """
        import jwt
        def current_user(token):
            return jwt.decode(token, KEY, algorithms=["HS256"], audience="api", verify=True)["sub"]
        """}, False, ""),
    ("PSC-AUTHN-002", {"src/auth.js": """
        const { verify } = require('jsonwebtoken');
        exports.read = (token) => verify(token, KEY, { audience: 'api' });
        """}, True, "verify(token, KEY"),
    ("PSC-AUTHN-003", {"src/auth.js": """
        const { verify } = require('jsonwebtoken');
        exports.read = (token) => verify(token, KEY, { algorithms: ['HS256'] });
        """}, True, "verify(token, KEY"),
    ("PSC-AUTHN-003", {"app/auth.py": """
        import jwt as pyjwt
        def read(token):
            return pyjwt.decode(token, KEY, algorithms=["HS256"], audience="api", options={"verify_exp": False})
        """}, True, "verify_exp"),
    ("PSC-AUTHN-004", {"src/auth.js": """
        const { sign } = require('jsonwebtoken');
        exports.issue = (id) => sign({ id }, 'hj3k-literal-9921', { expiresIn: '15m' });
        """}, True, "sign({ id }"),
    ("PSC-AUTHN-004", {"app/auth.py": """
        from jwt import encode
        def issue(user):
            return encode({"sub": user, "exp": soon()}, "hj3k-literal-9921", algorithm="HS256")
        """}, True, "encode("),
    ("PSC-AUTHN-016", {"src/auth.js": """
        const { sign } = require('jsonwebtoken');
        exports.issue = (id) => sign({ id }, KEY);
        """}, True, "sign({ id }"),
    ("PSC-AUTHN-016", {"app/auth.py": """
        import jwt as pyjwt
        def issue(user):
            return pyjwt.encode({"sub": user}, KEY, algorithm="HS256")
        """}, True, "pyjwt.encode("),
    ("PSC-AUTHN-016", {"src/routes.js": """
        const jwt = require('jsonwebtoken');
        module.exports = (app) => {
          app.post('/a', (req, res) => {
            const payload = { id: 1, exp: soon() };
            res.json({ t: jwt.sign(payload, KEY) });
          });
          app.post('/b', (req, res) => {
            const claims = { id: 1 };
            res.json({ b: jwt.sign(claims, KEY) });
          });
        };
        """}, True, "{ b: jwt.sign(claims, KEY) }"),
    ("PSC-AUTHN-018", {"src/routes.js": """
        module.exports = (app) => {
          app.post('/login', (req, res) => {
            if (!checkPassword(req.body.password)) return res.status(401).end();
            req.session.userId = 1;
            res.end();
          });
          app.post('/logout', (req, res) => req.session.regenerate(() => res.end()));
        };
        """}, True, "req.session.userId = 1"),
    ("PSC-AUTHN-002", {"app/sso.py": """
        from jose import jwt
        def read_assertion(token):
            return jwt.decode(
                token,
                PARTNER_PUBLIC_KEY,
                audience="acme",
            )
        """}, True, "jwt.decode("),
    ("PSC-AUTHN-002", {"src/auth.ts": """
        import jwt from 'jsonwebtoken';
        export const verify = (t) => jwt.verify(t, KEY, { algorithms: ['HS256', 'none'], audience: 'api' });
        """}, True, "algorithms"),
    ("PSC-AUTHN-002", {"app/sso.py": """
        from jose import jwt
        def read_assertion(token):
            return jwt.decode(token, PARTNER_PUBLIC_KEY, algorithms=["RS256"], audience="acme")
        """}, False, ""),
    ("PSC-AUTHN-003", {"src/auth.ts": """
        import jwt from 'jsonwebtoken';
        export function requireAuth(req, res, next) {
          req.user = jwt.verify(token, JWT_SECRET);
          next();
        }
        """}, True, "jwt.verify(token, JWT_SECRET)"),
    ("PSC-AUTHN-003", {"app/auth.py": """
        import jwt
        def decode(token):
            return jwt.decode(token, KEY, algorithms=["HS256"], options={"verify_aud": False})
        """}, True, "verify_aud"),
    ("PSC-AUTHN-003", {"src/auth.ts": AUTH_TS}, False, ""),
    ("PSC-AUTHN-003", {"src/auth.ts": """
        import { jwtVerify } from 'jose';
        export const read = (token, key) => jwtVerify(token, key, { issuer: 'https://id.acme.test' });
        """}, True, "jwtVerify(token, key"),
    ("PSC-AUTHN-003", {"src/auth.ts": """
        import { jwtVerify } from 'jose';
        export const read = (token, key) => jwtVerify(token, key, { issuer: 'https://id.acme.test', audience: 'api' });
        """}, False, ""),
    ("PSC-AUTHN-003", {"app/auth.py": """
        import jwt
        def read(token):
            return jwt.decode(token, KEY, algorithms=["RS256"])
        """}, True, "jwt.decode(token"),
    ("PSC-AUTHN-004", {"src/config.ts": """
        export const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
        """}, True, "process.env.JWT_SECRET ||"),
    ("PSC-AUTHN-004", {"src/app.ts": """
        import session from 'express-session';
        app.use(session({ secret: 'keyboard cat', resave: false }));
        """}, True, "secret: 'keyboard cat'"),
    ("PSC-AUTHN-004", {"app/config.py": """
        import os
        SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret")
        """}, True, 'os.getenv("SECRET_KEY", "dev-secret")'),
    ("PSC-AUTHN-004", {"acme/settings.py": """
        SECRET_KEY = "django-insecure-q8r2m"
        """}, True, "SECRET_KEY ="),
    ("PSC-AUTHN-004", {"app/config.py": """
        import os
        ACCESS_TOKEN_TTL_SECONDS = int(os.getenv("ACCESS_TOKEN_TTL_SECONDS", "900"))
        JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "RS256")
        """, "src/app.ts": """
        app.use(session({ secret: process.env.SESSION_SECRET, resave: false }));
        """, "tests/test_auth.py": """
        SECRET_KEY = "test-secret"
        """}, False, ""),
    ("PSC-AUTHN-004", {"src/app.js": """
        const jwt = require('jsonwebtoken');
        const JWT_SECRET = 'mysupersecretkey123';
        exports.issue = (id) => jwt.sign({ id }, JWT_SECRET, { expiresIn: '1h' });
        """}, True, "const JWT_SECRET ="),
    ("PSC-AUTHN-004", {"src/config.ts": """
        export const JWT_SECRET: string = "a-very-secret-signing-key";
        """}, True, "export const JWT_SECRET"),
    ("PSC-AUTHN-004", {"src/app.js": """
        let SESSION_SECRET = "keyboard cat";
        app.use(session({ secret: SESSION_SECRET }));
        """}, True, "let SESSION_SECRET"),
    ("PSC-AUTHN-004", {"src/auth.service.ts": """
        export class AuthService {
          private readonly jwtSecret = 'mysupersecretkey123';
        }
        """}, True, "private readonly jwtSecret"),
    ("PSC-AUTHN-004", {"src/auth.js": """
        const jwt = require('jsonwebtoken');
        const key = 'shhhh';
        exports.issue = (id) => jwt.sign({ id }, key, { expiresIn: '1h' });
        """}, True, "const key = 'shhhh'"),
    ("PSC-AUTHN-004", {"src/config/auth.config.js": 'module.exports = { secret: "bezkoder-secret-key" };\n'}, True, "secret:"),
    ("PSC-AUTHN-004", {"src/config.js": "module.exports = { port: 3000, jwtSecret: 'secret' };\n"}, True, "jwtSecret"),
    ("PSC-AUTHN-004", {"src/app.js": "app.use(cookieParser('keyboard cat'));\n"}, True, "cookieParser"),
    ("PSC-AUTHN-004", {"src/app.js": "app.use(cookieParser(process.env.COOKIE_SECRET));\n"}, False, ""),
    # The name or the value says that it is not the secret itself.
    ("PSC-AUTHN-004", {"src/config.ts": """
        export const secretName = process.env.JWT_SECRET_NAME || 'prod-jwt';
        export const alias = process.env.JWT_SECRET || 'JWT_SECRET_PLACEHOLDER';
        export const none = process.env.SESSION_SECRET || 'undefined';
        export const port = process.env.SIGNING_SLOT || '8080';
        export const key = process.env.JWT_PRIVATE_KEY || '/etc/keys/jwt.pem';
        export const jwks = process.env.JWT_SIGNING || 'https://id.acme.test/jwks';
        export const prefix = process.env.HMAC_TAG || 'acme_';
        export const hash = process.env.ADMIN_SECRET || '$2b$12$abcdefghijklmnopqrstuv';
        """, "app/settings.py": """
        RESET_TOKEN = "password reset"
        """}, False, ""),
    ("PSC-AUTHN-004", {"src/config.ts": "export const key = process.env.JWT_SECRET || 'jwt-dev-fallback';\n"}, True, "JWT_SECRET"),
    ("PSC-AUTHN-004", {"src/oauth.ts": "export const google = { clientId: 'abc', clientSecret: 'GOCSX-a8s7d6f5g4h3' };\n"},
     True, "clientSecret"),
    ("PSC-AUTHN-004", {"src/app.js": """
        const sess = { secret: 'shhhh', resave: false };
        app.use(session(sess));
        """}, True, "secret: 'shhhh'"),
    ("PSC-AUTHN-004", {"src/app.js": "fastify.register(require('@fastify/jwt'), { secret: 'supersecret' });\n"}, True, "secret:"),
    ("PSC-AUTHN-004", {"app/__init__.py": """
        from flask import Flask
        app = Flask(__name__)
        app.config.from_mapping(
            DATABASE="app.sqlite",
            SECRET_KEY="mysecretvalue123",
        )
        """}, True, "SECRET_KEY="),
    ("PSC-AUTHN-004", {"app/settings.py": """
        from pydantic import Field
        from pydantic_settings import BaseSettings
        class Settings(BaseSettings):
            secret_key: str = Field(default="replace-this-value-9")
        """}, True, "secret_key"),
    ("PSC-AUTHN-004", {"src/i18n/en.js": """
        export default { secret: 'Secret', clientSecret: 'Client secret', privateKey: 'Private key',
                         signingKeyHint: 'Paste it', jwtSecret: 'JWT secret' };
        """, "src/schema.ts": """
        export const columns = { secret: 'text', clientSecret: 'varchar', signingKey: 'text', sessionSecret: 'string' };
        export const inputs = [{ type: 'password', name: 'secret', id: 'secret' }];
        """, "src/refs.ts": """
        export const cfg = { secretId: 'prod/db', secretName: 'prod-db', secretsPath: 'prod/app',
                             jwtSecret: 'prod/app/jwt', signing: 'asymmetric',
                             clientSecret: 'arn:aws:secretsmanager:us-east-1:1:secret:app' };
        const CLIENT_SECRET = 'client_secret';
        const TOKEN_KEY = 'auth_token_v2';
        const SESSION_KEY = 'my-app-session';
        const storage = { sessionKey: 'session', cookieKey: 'sid', jwtKey: 'app.jwt' };
        const secretRef = 'projects/acme/secrets/jwt';
        const signing = 'asymmetric';
        const SESSION_SECRET = process.env.SESSION_SECRET;
        const partial = { jwtSecret: 'prefix-' + suffix };
        """, "src/errors.ts": """
        export const errors = { password: 'invalid_password_1', token: 'invalid_token_1', apiKey: 'missing_api_key_1' };
        export const help = { password: 'Password must contain 8 chars' };
        export const routes = { resetPassword: 'reset-password-v2' };
        export const demo = { label: 'Password', password: 'Password123' };
        """, "src/form.tsx": """
        export const F = () => <Input
          secret="Client secret 1"
          apiKey="api-key-1"
        />;
        """}, False, ""),
    ("PSC-AUTHN-005", {"app/config.py": 'AWS_ACCESS_KEY_ID = "AKIA' + 'IOSFODNN7EXAMPLE"\n'}, True, "AWS_ACCESS_KEY_ID"),
    ("PSC-AUTHN-005", {".env": "STRIPE_KEY=sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc\n"}, True, "STRIPE_KEY"),
    ("PSC-AUTHN-005", {"package-lock.json": '{"resolved": "sk_live_' + '4eC39HqLyjWDarjtT1zdp7dc"}\n',
                       "yarn.lock": "key sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc\n"}, False, ""),
    # A Stripe test key moves no money, and a JWT in source is usually a sample or an expired token.
    ("PSC-AUTHN-005", {"src/pay.ts": "export const key = 'sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc';\n",
                       "src/sample.ts": "export const t = 'eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef-0123456789';\n"},
     False, ""),
    ("PSC-AUTHN-005", {"src/aws.ts": "const key = process.env.AWS_ACCESS_KEY_ID;\n",
                       "tests/fixtures.py": 'KEY = "AKIA' + 'IOSFODNN7EXAMPLE"\n'}, False, ""),
    ("PSC-AUTHN-006", {"src/app.ts": """
        app.use(session({
          secret: process.env.SESSION_SECRET,
          cookie: { secure: false, maxAge: 3600000 },
        }));
        """}, True, "secure: false"),
    ("PSC-AUTHN-006", {"acme/settings.py": "SESSION_COOKIE_SECURE = False\n"}, True, "SESSION_COOKIE_SECURE = False"),
    ("PSC-AUTHN-006", {"src/mailer.ts": """
        import nodemailer from 'nodemailer';
        export const transport = nodemailer.createTransport({ host: 'smtp.acme.test', port: 587, secure: false });
        """}, False, ""),
    ("PSC-AUTHN-004", {"src/oauth.ts": """
        export const options = { prefix: { clientSecret: "fbocs_" } };
        type Policy = { password_required_characters: "abc:ABC" | "abc:ABC:123" | null };
        """, "app/settings.py": '''
        """Example .env:
        ORACLE_DB_PASSWORD = "hunter2-oracle-pass"
        """
        secrets_dir = "/run/secrets"
        ADMIN_PASSWORD_HASH = "$2b$12$KIXQJbYq1bGd9PAx3lrl5eQ2e0b8iE5vH9oTz3mW0gq1cN2uYv6aS"
        ''', "vitestSetup.ts": """
        vi.mock("@/lib/constants", () => ({ GITHUB_SECRET: "test-github-secret" }));
        """}, False, ""),
    ("PSC-AUTHN-007", {"crm/views.py": """
        from django.contrib.auth.decorators import login_required
        from django.views.decorators.csrf import csrf_exempt
        @csrf_exempt
        @login_required
        def update_stage(request, pk):
            Deal.objects.filter(pk=pk).update(stage=request.POST["stage"])
        """}, True, "@csrf_exempt"),
    ("PSC-AUTHN-007", {"crm/views.py": """
        from django.views.decorators.csrf import csrf_exempt
        @csrf_exempt
        def update_stage(request, pk):
            Deal.objects.filter(owner=request.user, pk=pk).update(stage=request.POST["stage"])
        """}, True, "@csrf_exempt"),
    ("PSC-AUTHN-007", {"hc/api/views.py": """
        from django.views.decorators.csrf import csrf_exempt
        @csrf_exempt
        def ping(request, code):
            Check.objects.filter(code=code).update(last_ping=now())
        """}, False, ""),
    ("PSC-AUTHN-007", {"billing/views.py": """
        from django.views.decorators.csrf import csrf_exempt
        @csrf_exempt
        def stripe_webhook(request):
            event = stripe.Webhook.construct_event(request.body, request.headers["Stripe-Signature"], SECRET)
        """}, False, ""),
    ("PSC-AUTHN-008", {"web/src/api.ts": "localStorage.setItem('token', data.accessToken);\n"}, True, "localStorage.setItem('token'"),
    ("PSC-AUTHN-008", {"web/src/theme.ts": "localStorage.setItem('theme', 'dark');\n"}, False, ""),
    ("PSC-AUTHN-009", {"src/lib/passwords.ts": """
        import crypto from 'crypto';
        export const hashPassword = (password) => crypto.createHash('sha256').update(password).digest('hex');
        """}, True, "createHash('sha256')"),
    ("PSC-AUTHN-009", {"app/auth.py": """
        import hashlib
        def hash_password(password: str) -> str:
            return hashlib.sha256(password.encode()).hexdigest()
        """}, True, "hashlib.sha256(password"),
    ("PSC-AUTHN-009", {"src/lib/keys.ts": """
        import crypto from 'crypto';
        import bcrypt from 'bcrypt';
        export const hashKey = (apiKey) => crypto.createHash('sha256').update(apiKey).digest('hex');
        export const hashPassword = (password) => bcrypt.hash(password, 12);
        """}, False, ""),
    ("PSC-AUTHN-009", {"src/hash.js": """
        const crypto = require('crypto');
        function hashPassword(pw) {
          return crypto.createHash('sha256').update(pw).digest('hex');
        }
        """}, True, "createHash('sha256')"),
    ("PSC-AUTHN-009", {"app/hash.py": """
        import hashlib
        def password_digest(raw):
            return hashlib.new("sha1", raw.encode()).hexdigest()
        """}, True, "hashlib.new"),
    ("PSC-AUTHN-009", {"src/hash.js": "const h = bcrypt.hashSync(password, 4);\n"}, True, "bcrypt.hashSync"),
    ("PSC-AUTHN-009", {"src/register.js": """
        app.post('/register', async (req, res) => {
          const { email, password } = req.body;
          const user = new User({ email, password });
          await user.save();
        });
        """}, True, "new User({ email, password })"),
    ("PSC-AUTHN-009", {"src/register.ts": """
        export async function register(req, res) {
          await prisma.user.create({ data: { email: req.body.email, password: req.body.password } });
        }
        """}, True, "password: req.body.password"),
    ("PSC-AUTHN-009", {"src/login.js": """
        app.post('/login', async (req, res) => {
          const user = await User.findOne({ email: req.body.email });
          if (user.password !== req.body.password) return res.status(401).end();
          res.end();
        });
        """}, True, "user.password !== req.body.password"),
    ("PSC-AUTHN-009", {"src/login.js": """
        app.post('/login', async (req, res) => {
          const { email, password } = req.body;
          const user = await User.findOne({ email, password });
          res.json(user);
        });
        """}, True, "User.findOne({ email, password })"),
    ("PSC-AUTHN-009", {"app/login.py": """
        def login():
            user = User.query.filter_by(email=request.form["email"], password=request.form["password"]).first()
            return user
        """}, True, "filter_by("),
    ("PSC-AUTHN-009", {"app/login.py": """
        def login(form):
            user = find_user(form.email)
            if user.password == form.password:
                return user
        """}, True, "user.password == form.password"),
    ("PSC-AUTHN-009", {"src/register.js": """
        app.post('/register', async (req, res) => {
          const { email, password } = req.body;
          const hashed = await bcrypt.hash(password, 12);
          await User.create({ email, password: hashed });
          if (req.body.password !== req.body.confirmPassword) return res.status(400).end();
        });
        app.post('/login', async (req, res) => {
          const { email, password } = req.body;
          const user = await User.findOne({ email });
          if (!(await bcrypt.compare(password, user.password))) return res.status(401).end();
        });
        app.post('/signup', async (req, res) => {
          const { email, password } = req.body;
          await supabase.auth.signUp({ email, password });
        });
        """, "src/pwned.js": """
        const crypto = require('crypto');
        async function pwned(password) {
          const hash = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
          return fetch('https://api.pwnedpasswords.com/range/' + hash.slice(0, 5));
        }
        """, "app/pwned.py": """
        import hashlib
        def is_pwned(password):
            digest = hashlib.sha1(password.encode()).hexdigest()
            return requests.get(f"https://api.pwnedpasswords.com/range/{digest[:5]}").text
        """, "app/login.py": """
        def login(form):
            user = User.query.filter_by(email=form.email).first()
            if check_password_hash(user.password, form.password):
                return user
            if form.password != form.password_confirm:
                return None
        """, "src/cache.js": """
        const etag = (body) => crypto.createHash('md5').update(body).digest('hex');
        """}, False, ""),
    ("PSC-AUTHN-009", {"src/models/User.js": """
        userSchema.pre('save', async function (next) {
          this.password = await bcrypt.hash(this.password, 12);
          next();
        });
        """, "src/register.js": """
        app.post('/register', async (req, res) => {
          const { email, password } = req.body;
          await User.create({ email, password });
        });
        """}, False, ""),
    ("PSC-AUTHN-010", {"src/middleware/internal.ts": """
        export function internalAuth(req, res, next) {
          req.user = { id: req.headers['x-user-id'] };
          next();
        }
        """}, True, "req.headers['x-user-id']"),
    ("PSC-AUTHN-010", {"app/routers/admin.py": """
        def is_admin(request):
            return request.headers.get("X-Role") == "admin"
        """}, True, 'request.headers.get("X-Role")'),
    ("PSC-AUTHN-010", {"src/log.ts": "logger.info({ requestId: req.headers['x-request-id'] });\n"}, False, ""),
    ("PSC-AUTHN-011", {"src/auth.ts": AUTH_TS, "src/app.ts": """
        import express from 'express';
        import { requireAuth } from './auth';
        import { prisma } from './db';
        const app = express();
        app.get('/healthz', (req, res) => res.json({ ok: true }));
        app.post('/api/invoices/export', async (req, res) => {
          await prisma.invoice.updateMany({ where: { status: 'open' }, data: { exported: true } });
          res.json({ ok: true });
        });
        app.use('/api', requireAuth);
        app.get('/api/invoices/:id', async (req, res) => {
          res.json(await prisma.invoice.findFirst({ where: { id: req.params.id, ownerId: req.user.id } }));
        });
        """}, True, "app.post('/api/invoices/export'"),
    ("PSC-AUTHN-011", {"src/auth.ts": AUTH_TS, "src/app.ts": """
        import express from 'express';
        import { requireAuth } from './auth';
        const app = express();
        app.get('/healthz', (req, res) => res.json({ ok: true }));
        app.use('/api', requireAuth);
        app.post('/api/invoices/export', async (req, res) => {
          await prisma.invoice.updateMany({ where: { ownerId: req.user.id }, data: { exported: true } });
          res.json({ ok: true });
        });
        """}, False, ""),
    ("PSC-AUTHN-012", {"src/routes/webhooks.ts": """
        import { Router } from 'express';
        const router = Router();
        router.post('/webhooks/stripe', async (req, res) => {
          await prisma.payment.update({ where: { id: req.body.data.object.id }, data: { status: 'paid' } });
          res.sendStatus(200);
        });
        export default router;
        """, "src/app.ts": "import webhooks from './routes/webhooks';\nconst app = express();\napp.use(webhooks);\n"},
     True, "router.post('/webhooks/stripe'"),
    ("PSC-AUTHN-012", {"src/routes/webhooks.ts": """
        import { Router } from 'express';
        const router = Router();
        router.post('/webhooks/stripe', async (req, res) => {
          const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], SECRET);
          await prisma.payment.update({ where: { id: event.data.object.id }, data: { status: 'paid' } });
          res.sendStatus(200);
        });
        export default router;
        """, "src/app.ts": "import webhooks from './routes/webhooks';\nconst app = express();\napp.use(webhooks);\n"},
     False, ""),
    # The signature check sits in a function the handler calls.
    ("PSC-AUTHN-012", {"src/lib/deliveries.ts": """
        import { createHmac } from 'node:crypto';
        export function readDelivery(req) {
          const mac = createHmac('sha256', process.env.HOOK_KEY).update(req.rawBody).digest('hex');
          if (mac !== req.headers['x-mac']) throw new Error('forged');
          return req.body;
        }
        """, "src/routes/webhooks.ts": """
        import { Router } from 'express';
        import { readDelivery } from '../lib/deliveries';
        const router = Router();
        router.post('/webhooks/billing', async (req, res) => {
          const event = readDelivery(req);
          await prisma.payment.update({ where: { id: event.id }, data: { status: 'paid' } });
          res.sendStatus(200);
        });
        export default router;
        """, "src/app.ts": "import webhooks from './routes/webhooks';\nconst app = express();\napp.use(webhooks);\n"},
     False, ""),
    ("PSC-AUTHN-012", {"app.py": """
        import hmac
        from flask import Flask, request
        app = Flask(__name__)
        def read_delivery():
            if not hmac.compare_digest(request.headers["X-Mac"], expected(request.data)):
                raise Forged()
            return request.get_json()
        @app.post("/webhooks/billing")
        def billing():
            event = read_delivery()
            Payment.query.filter_by(id=event["id"]).update({"status": "paid"})
            return "", 204
        """}, False, ""),
    ("PSC-AUTHN-012", {"app.py": """
        from flask import Flask, request
        app = Flask(__name__)
        def read_delivery():
            return request.get_json()
        @app.post("/webhooks/billing")
        def billing():
            event = read_delivery()
            Payment.query.filter_by(id=event["id"]).update({"status": "paid"})
            return "", 204
        """}, True, "/webhooks/billing"),
    ("PSC-AUTHN-012", {"src/routes/webhooks.ts": """
        import { Router } from 'express';
        const router = Router();
        router.get('/webhooks/:id', async (req, res) => res.json(await prisma.webhook.findMany()));
        router.delete('/webhooks/:id', async (req, res) => res.json(await prisma.webhook.delete({ where: { id: req.params.id } })));
        router.post('/webhooks/:id/:token', async (req, res) => {
          const hook = await prisma.webhook.findFirst({ where: { id: req.params.id, token: req.params.token } });
          await prisma.message.create({ data: { hookId: hook.id, body: req.body.text } });
          res.sendStatus(204);
        });
        router.post('/vercel/webhook', async (req, res) => {
          await handleVercel.execute({ body: req.body, signature: req.headers['x-vercel-signature'] });
          res.sendStatus(200);
        });
        export default router;
        """, "src/app.ts": "import webhooks from './routes/webhooks';\nconst app = express();\napp.use(webhooks);\n"},
     False, ""),
    ("PSC-AUTHN-013", {"web/src/login.ts": """
        export const loginUrl = `${AUTH_URL}/authorize?response_type=token&client_id=${CLIENT_ID}`;
        """}, True, "response_type=token"),
    ("PSC-AUTHN-013", {"src/oauth.ts": """
        const body = new URLSearchParams({ grant_type: 'password', username, password });
        """}, True, "grant_type: 'password'"),
    ("PSC-AUTHN-013", {"src/oauth.ts": """
        const params = { response_type: 'code', code_challenge: challenge, code_challenge_method: 'S256', state };
        """}, False, ""),
    ("PSC-AUTHN-014", {"app/lab_client.py": """
        import requests
        def send(result):
            return requests.post(LAB_URL, json=result, verify=False, timeout=10)
        """}, True, "verify=False"),
    ("PSC-AUTHN-014", {"src/http.ts": "export const agent = new https.Agent({ rejectUnauthorized: false });\n"}, True,
     "rejectUnauthorized: false"),
    ("PSC-AUTHN-014", {"app/lab_client.py": """
        import jwt, requests
        def send(result):
            return requests.post(LAB_URL, json=result, verify=CA_BUNDLE, timeout=10)
        """}, False, ""),
    ("PSC-AUTHN-015", {"app/deps.py": """
        def verify_lab_api_key(x_api_key: str = Header(...)):
            if x_api_key == settings.LAB_API_KEY:
                return True
            raise HTTPException(status_code=401)
        """}, True, "x_api_key == settings.LAB_API_KEY"),
    ("PSC-AUTHN-015", {"app/deps.py": """
        import hmac
        def verify_lab_api_key(x_api_key: str = Header(...)):
            if x_api_key is None or token_type != "bearer":
                raise HTTPException(status_code=401)
            if not hmac.compare_digest(x_api_key, settings.LAB_API_KEY):
                raise HTTPException(status_code=401)
        """}, False, ""),
    ("PSC-AUTHN-015", {"src/invites.ts": """
        export async function accept(req, res) {
          const invite = await db.invite.findUnique({ where: { id: req.params.id } });
          if (invite.token !== req.body.token) return res.status(403).end();
        }
        """}, True, "invite.token !== req.body.token"),
    ("PSC-AUTHN-015", {"src/auth/sso.service.ts": """
        if (authProvider === AuthProviderEnum.Password) { return passwordLogin(); }
        const isApiKeyAuth = user.scheme === ApiAuthSchemeEnum.API_KEY;
        const willBeSecret = data.type === BaseVariableValueType.SECRET;
        if (body.apiKey === SYNC_SECRET_MASK) { keep(); }
        """, "app/schemas.py": """
        def check(cls, value, info):
            if info.data["password"] != info.data["password_confirm"]:
                raise ValueError("mismatch")
            if response.content == b"invalid_token":
                return None
        """, "app/models.py": """
        stmt = update(Auth).where(
            Auth.id == auth_id,
            Auth.password == auth.password,
        )
        """, "web/reset-form.tsx": """
        'use client';
        export function ResetForm() {
          const ok = shareToken?.token === share.token;
        }
        """}, False, ""),
    ("PSC-AUTHN-015", {"src/login.js": "if (user.password !== req.body.password) deny();\n"}, False, ""),
    ("PSC-AUTHN-016", {"src/lib/tokens.ts": """
        import jwt from 'jsonwebtoken';
        export function issueAccessToken(user) {
          return jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET);
        }
        """}, True, "jwt.sign("),
    ("PSC-AUTHN-016", {"app/auth.py": """
        import jwt
        def create_access_token(user):
            payload = {"sub": str(user.id), "role": user.role}
            return jwt.encode(payload, SECRET_KEY, algorithm="HS256")
        """}, True, "jwt.encode(payload"),
    ("PSC-AUTHN-016", {"src/lib/tokens.ts": """
        import jwt from 'jsonwebtoken';
        export const issue = (user) => jwt.sign({ sub: user.id }, JWT_SECRET, { expiresIn: '15m' });
        """, "app/auth.py": """
        import jwt, datetime
        def create_access_token(user):
            payload = {"sub": str(user.id), "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=15)}
            return jwt.encode(payload, SECRET_KEY, algorithm="HS256")
        """}, False, ""),
    ("PSC-AUTHN-017", {"src/auth.ts": AUTH_TS, "src/app.ts": LOGIN_APP,
                       "package.json": '{"dependencies": {"express": "4.19.2"}}'}, True, ""),
    ("PSC-AUTHN-017", {"src/auth.ts": AUTH_TS, "src/app.ts": "import rateLimit from 'express-rate-limit';\n" + LOGIN_APP,
                       "package.json": '{"dependencies": {"express": "4.19.2", "express-rate-limit": "7.4.0"}}'}, False, ""),
    ("PSC-AUTHN-018", {"src/routes/auth.ts": """
        import { Router } from 'express';
        const router = Router();
        router.post('/auth/login', async (req, res) => {
          const user = await checkPassword(req.body.email, req.body.password);
          req.session.userId = user.id;
          res.json({ ok: true });
        });
        export default router;
        """}, True, "req.session.userId = user.id"),
    ("PSC-AUTHN-018", {"src/routes/auth.ts": """
        import { Router } from 'express';
        const router = Router();
        router.post('/auth/login', async (req, res) => {
          const user = await checkPassword(req.body.email, req.body.password);
          req.session.regenerate(() => {
            req.session.userId = user.id;
            res.json({ ok: true });
          });
        });
        export default router;
        """}, False, ""),
    ("PSC-AUTHN-018", {"src/routes/auth.ts": """
        import { Router } from 'express';
        const router = Router();
        router.post('/login', async (req, res) => {
          const user = await checkPassword(req.body.email, req.body.password);
          await regenerateSession(req);
          req.session.userId = user.id;
          res.json({ ok: true });
        });
        export default router;
        """}, False, ""),
    ("PSC-AUTHN-019", {"src/app.ts": """
        app.use((req, res, next) => {
          res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
          next();
        });
        """}, False, ""),
    ("PSC-AUTHN-019", {"src/app.ts": "app.use(cors({ origin: true, credentials: true }));\n"}, True, "origin: true"),
    ("PSC-AUTHN-019", {"app/main.py": """
        from fastapi.middleware.cors import CORSMiddleware
        app.add_middleware(
            CORSMiddleware,
            allow_origins=["*"],
            allow_credentials=True,
        )
        """}, True, 'allow_origins=["*"]'),
    ("PSC-AUTHN-019", {"acme/settings.py": "CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True\n"}, True,
     "CORS_ALLOW_ALL_ORIGINS = True"),
    ("PSC-AUTHN-019", {"src/app.ts": "app.use(cors({ origin: ['https://app.acme.test'], credentials: true }));\n",
                       "app/main.py": 'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False)\n'},
     False, ""),
    ("PSC-AUTHN-019", {"src/cors.js": """
        module.exports = (req, res, next) => {
          res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
          res.setHeader('Access-Control-Allow-Credentials', 'true');
          next();
        };
        """}, True, "req.headers.origin"),
    ("PSC-AUTHN-019", {"src/app.js": """
        app.use(cors({ origin: (o, cb) => cb(null, o), credentials: true }));
        if (process.env.NODE_ENV === 'test') { allowAll(); }
        """}, True, "cb(null, o)"),
    ("PSC-AUTHN-019", {"src/app.js": "app.use(cors({ origin: (origin, callback) => { callback(null, true); }, credentials: true }));\n"},
     True, "callback(null, true)"),
    ("PSC-AUTHN-019", {"src/app.js": "app.use(cors({ origin: 'null', credentials: true }));\n"}, True, "'null'"),
    ("PSC-AUTHN-019", {"app/main.py": """
        origins = ["*"]
        app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True)
        """}, True, "origins"),
    ("PSC-AUTHN-019", {"app/main.py": """
        app.add_middleware(CORSMiddleware, allow_origin_regex="https://.*", allow_credentials=True)
        """}, True, "allow_origin_regex"),
    ("PSC-AUTHN-019", {"app/__init__.py": 'CORS(app, resources={r"/api/*": {"origins": "*"}}, supports_credentials=True)\n'}, True, "CORS("),
    ("PSC-AUTHN-019", {"app/__init__.py": "CORS(app, supports_credentials=True)\n"}, True, "CORS("),
    ("PSC-AUTHN-019", {"app/cors.py": """
        def add_cors(response):
            response.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin")
            response.headers["Access-Control-Allow-Credentials"] = "true"
            return response
        """}, True, "Allow-Origin"),
    ("PSC-AUTHN-019", {"src/cors.js": """
        module.exports = (req, res, next) => {
          const origin = req.headers.origin;
          if (ALLOWED.includes(origin)) {
            res.setHeader('Access-Control-Allow-Origin', origin);
            res.setHeader('Access-Control-Allow-Credentials', 'true');
          }
          next();
        };
        """, "src/cors2.js": """
        module.exports = (req, res, next) => {
          const origin = req.headers.origin;
          res.setHeader('Access-Control-Allow-Credentials', 'true');
          if (origin && ALLOWED.has(origin)) res.setHeader('Access-Control-Allow-Origin', origin);
          next();
        };
        exports.early = (req, res, next) => {
          const origin = req.headers.origin;
          if (!ALLOWED.includes(origin)) return next();
          res.setHeader('Access-Control-Allow-Origin', origin);
        };
        """, "src/app.js": """
        app.use(cors({ origin: (origin, cb) => cb(null, ALLOWED.includes(origin)), credentials: true }));
        app.use(cors({ origin: (origin, cb) => { if (ALLOWED.includes(origin)) cb(null, origin); else cb(new Error('no')); }, credentials: true }));
        """, "app/cors.py": """
        def add_cors(response):
            origin = request.headers.get("Origin")
            if origin in ALLOWED_ORIGINS:
                response.headers["Access-Control-Allow-Origin"] = origin
                response.headers["Access-Control-Allow-Credentials"] = "true"
            return response
        """, "app/main.py": """
        origins = ["https://app.acme.test"]
        app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True)
        CORS(app, origins=["https://app.acme.test"], supports_credentials=True)
        CORS(app, resources={r"/api/*": {"origins": ["https://app.acme.test"]}}, supports_credentials=True)
        CORS(app)
        """}, False, ""),
    ("PSC-AUTHN-019", {"src/cors.js": """
        module.exports = (req, res, next) => {
          const origin = req.headers.origin;
          if (req.method === 'OPTIONS') {
            res.setHeader('Access-Control-Allow-Origin', origin);
            res.setHeader('Access-Control-Allow-Credentials', 'true');
          }
          next();
        };
        """}, True, "'Access-Control-Allow-Origin', origin"),
    ("PSC-AUTHN-020", {"package.json": '{\n  "dependencies": {\n    "jsonwebtoken": "^8.5.1"\n  }\n}\n',
                       "package-lock.json": '{"packages": {"node_modules/jsonwebtoken": {"version": "8.5.1"}}}'},
     True, '"jsonwebtoken"'),
    ("PSC-AUTHN-020", {"requirements.txt": "fastapi==0.110.0\npython-jose==3.3.0\n", "app/sso.py": """
        from jose import jwt
        def read(token):
            return jwt.decode(token, KEY, audience="acme")
        """}, True, "python-jose"),
    ("PSC-AUTHN-020", {"package.json": '{"dependencies": {"jsonwebtoken": "9.0.2", "next": "14.1.0"}}'}, False, ""),
    # Decoding in the browser only reads the user's own token.
    ("PSC-AUTHN-001", {"src/session.ts": """
        'use client';
        import { jwtDecode } from 'jwt-decode';
        export function load(req, token) { req.user = jwtDecode(token); }
        """}, False, ""),
    ("PSC-AUTHN-007", {"acme/views.py": """
        @method_decorator(csrf_exempt, name="dispatch")
        class Transfer(View):
            def post(self, request):
                Transfer.objects.create(owner=request.user, amount=request.POST["amount"])
        """}, True, "method_decorator"),
    ("PSC-AUTHN-007", {"acme/urls.py": """
        from django.urls import path
        from django.views.decorators.csrf import csrf_exempt
        from acme import views
        urlpatterns = [path("transfer", csrf_exempt(views.Transfer.as_view()))]
        """, "acme/views.py": """
        class Transfer(View):
            def post(self, request):
                Transfer.objects.create(owner=request.user, amount=request.POST["amount"])
        """}, True, "as_view"),
    # The password does not come from the request.
    ("PSC-AUTHN-009", {"src/seed.ts": """
        export async function seed(email) {
          const password = generate();
          await prisma.user.create({ data: { email, password } });
        }
        """, "app/seed.py": """
        def seed(config):
            user = User(email=config.email, password=config.password)
            db.session.add(user)
        """}, False, ""),
    ("PSC-AUTHN-010", {"src/table.ts": "export const owner = (row) => row['x-user-id'];\n"}, False, ""),
    ("PSC-AUTHN-016", {"src/auth.ts": """
        import jwt from 'jsonwebtoken';
        export function issue(user) {
          const payload = { sub: user.id };
          payload.exp = Math.floor(Date.now() / 1000) + 900;
          return jwt.sign(payload, process.env.JWT_SECRET, { algorithm: 'HS256' });
        }
        """}, False, ""),
    ("PSC-AUTHN-017", {"src/app.ts": LOGIN_APP, "src/auth.ts": AUTH_TS,
                       "package.json": '{"dependencies": {"express": "4.21.0", "express-rate-limit": "7.5.0"}}'}, False, ""),
    ("PSC-AUTHN-018", {"src/tour.ts": """
        export function remember(req, res) {
          req.session.userId = req.user.id;
          res.json({ tour: 'done' });
        }
        """, "acme/views.py": """
        def sign_in(request):
            user = authenticate(request, password=request.POST["password"])
            request.session.cycle_key()
            request.session["user_id"] = user.pk
        """}, False, ""),
    ("PSC-AUTHN-018", {"acme/views.py": """
        def sign_in(request):
            user = authenticate(request, password=request.POST["password"])
            request.session["user_id"] = user.pk
        """}, True, 'request.session["user_id"]'),
    ("PSC-AUTHN-019", {"src/app.ts": "app.use(cors({ origin: true }));\n"}, False, ""),
]


def _source_line(result, finding):
    path = pathlib.Path(result.root) / finding.location.path
    lines = path.read_text(encoding="utf-8").split("\n")
    return lines[finding.location.line - 1] if 0 < finding.location.line <= len(lines) else ""


class AuthnRules(unittest.TestCase):
    def _scan(self, files):
        result = scan_files({k: textwrap.dedent(v) for k, v in files.items()})
        self.addCleanup(shutil.rmtree, result.root, True)
        return result

    def test_each_case(self):
        for i, (rule_id, files, expect_hit, contains) in enumerate(CASES):
            with self.subTest(case=i, rule=rule_id, expect=expect_hit):
                result = self._scan(files)
                found = hits(result, rule_id)
                if not expect_hit:
                    self.assertEqual([], [(f.location.path, f.location.line, f.message) for f in found])
                    continue
                self.assertTrue(found, f"{rule_id} not reported; rule errors: {result.coverage.rule_errors}")
                if contains:
                    lines = [_source_line(result, f) for f in found]
                    self.assertTrue(any(contains in ln for ln in lines), lines)

    def test_unauthenticated_admin_route_is_critical_and_consistent_app_is_high_confidence(self):
        result = self._scan({"src/auth.ts": AUTH_TS, "src/app.ts": """
            import express from 'express';
            import { requireAuth } from './auth';
            const app = express();
            app.delete('/admin/users/:id', async (req, res) => {
              await prisma.user.delete({ where: { id: req.params.id } });
              res.sendStatus(204);
            });
            app.get('/api/me', requireAuth, (req, res) => res.json(req.user));
            """})
        f = hits(result, "PSC-AUTHN-011")[0]
        self.assertEqual("critical", f.severity)
        self.assertEqual("high", f.confidence)
        self.assertEqual("DELETE /admin/users/:id", f.entrypoint)

    def test_confidence_says_what_the_line_shows(self):
        cases = (
            ("PSC-AUTHN-001", {"a.ts": "import jwt from 'jsonwebtoken';\nconst f = (req, t) => { req.user = jwt.decode(t); };\n"}, "high"),
            ("PSC-AUTHN-001", {"a.ts": "import jwt from 'jsonwebtoken';\nconst f = (t) => { const c = jwt.decode(t); log(c); };\n"}, "medium"),
            ("PSC-AUTHN-004", {"a.ts": "const jwtSecret = 'made-up-signing-value';\n"}, "high"),
            ("PSC-AUTHN-004", {"a.ts": "const jwtSecret = 'your-secret-goes-here';\n"}, "medium"),
            ("PSC-AUTHN-005", {"a.py": 'KEY = "AKIA' + 'IOSFODNN7EXAMPLE"\n'}, "medium"),
            ("PSC-AUTHN-005", {"a.py": 'KEY = "AKIA' + 'MADEUPVALUE00000"\n'}, "high"),
            ("PSC-AUTHN-008", {"a.ts": "localStorage.setItem('accessToken', t);\n"}, "high"),
            ("PSC-AUTHN-008", {"a.ts": "localStorage.setItem(accessTokenKey, t);\n"}, "medium"),
            ("PSC-AUTHN-010", {"a.ts": "const id = req.headers['x-user-id'];\n"}, "high"),
            ("PSC-AUTHN-010", {"a.ts": "const id = req.headers['x-consumer-id'];\n"}, "low"),
        )
        for rule_id, files, confidence in cases:
            with self.subTest(rule=rule_id, files=files):
                found = hits(self._scan(files), rule_id)
                self.assertEqual([confidence], [f.confidence for f in found])
                if confidence == "low" or (confidence == "medium" and rule_id in ("PSC-AUTHN-004", "PSC-AUTHN-005")):
                    self.assertTrue(found[0].assumptions)

    def test_an_unverified_peek_that_only_routes_is_not_critical(self):
        head = "import jwt\nUNVERIFIED = {'verify_signature': False}\n"
        # (name of the function and its body, whether it is only a peek)
        for source, peek in (
            ("def is_acme_token(token) -> bool:\n    try:\n        claims = jwt.decode(token, options=UNVERIFIED)\n"
             "    except jwt.PyJWTError:\n        return False\n    return claims.get('iss') == ISSUER\n", True),
            ("def from_partner(token):\n    claims = jwt.decode(token, options={'verify_signature': False})\n"
             "    audience = claims.get('aud', [])\n    if isinstance(audience, str):\n        audience = [audience]\n"
             "    return AUDIENCE in audience and claims['iss'].startswith(PREFIX)\n", True),
            ("def is_partner(token) -> bool:\n    return jwt.decode(token, options=UNVERIFIED)['iss'] == PARTNER\n", True),
            # A decision about who the caller is or what they may do.
            ("def is_admin(token) -> bool:\n    claims = jwt.decode(token, options=UNVERIFIED)\n    return claims['role'] == 'admin'\n", False),
            ("def is_owner(token, owner) -> bool:\n    return jwt.decode(token, options=UNVERIFIED)['sub'] == owner\n", False),
            # A check that takes the claims for proof.
            ("def is_valid_token(token) -> bool:\n    claims = jwt.decode(token, options=UNVERIFIED)\n    return claims['iss'] == ISSUER\n", False),
            ("def authenticate(token) -> bool:\n    claims = jwt.decode(token, options=UNVERIFIED)\n    return claims['aud'] == AUDIENCE\n", False),
            # The claims leave the function.
            ("def claims_of(token):\n    claims = jwt.decode(token, options=UNVERIFIED)\n    if claims['iss'] != ISSUER:\n        return None\n"
             "    return claims\n", False),
            ("def subject(token):\n    claims = jwt.decode(token, options=UNVERIFIED)\n    return claims['sub']\n", False),
            ("def load(self, token) -> bool:\n    claims = jwt.decode(token, options=UNVERIFIED)\n    self.claims = claims\n"
             "    return claims['iss'] == ISSUER\n", False),
            ("def load(request, token) -> bool:\n    claims = jwt.decode(token, options=UNVERIFIED)\n    request.state.user = claims['sub']\n"
             "    return claims['iss'] == ISSUER\n", False),
            ("def known(token) -> bool:\n    claims = jwt.decode(token, options=UNVERIFIED)\n    return users.exists(claims['sub'])\n", False),
            ("def known(token) -> bool:\n    return users.exists(**jwt.decode(token, options=UNVERIFIED))\n", False),
            ("def known(token) -> bool:\n    return tenants.exists(jwt.decode(token, options=UNVERIFIED)['iss'])\n", False),
            ("def copied(token):\n    claims = jwt.decode(token, options=UNVERIFIED)\n    result = claims\n    return result\n", False),
        ):
            with self.subTest(source=source):
                found = [(f.severity, f.confidence) for f in hits(self._scan({"app/auth.py": head + source}), "PSC-AUTHN-001")]
                self.assertEqual([("low", "low")] if peek else [("critical", "high")], found)
        both = ("def is_acme(token) -> bool:\n    return jwt.decode(token, options=UNVERIFIED)['iss'] == ACME\n"
                "def subject(token):\n    return jwt.decode(token, options=UNVERIFIED)['sub']\n")
        self.assertEqual([("critical", 6), ("low", 4)], sorted(
            (f.severity, f.location.line) for f in hits(self._scan({"app/auth.py": head + both}), "PSC-AUTHN-001")))

    def test_a_javascript_peek_that_only_routes_is_not_critical(self):
        head = "const jwt = require('jsonwebtoken');\n"
        for source, peek in (
            ("function isAcmeToken(token) {\n  const claims = jwt.decode(token);\n  return claims?.iss === ISSUER;\n}\n", True),
            ("const fromPartner = (token) => {\n  const c = jwt.decode(token);\n  if (!c) return false;\n"
             "  return c.iss.startsWith(PARTNER) && c.aud === AUDIENCE;\n};\n", True),
            ("function isAdmin(token) {\n  const claims = jwt.decode(token);\n  return claims.role === 'admin';\n}\n", False),
            ("function isValidToken(token) {\n  const claims = jwt.decode(token);\n  return claims.iss === ISSUER;\n}\n", False),
            ("function load(token) {\n  const claims = jwt.decode(token);\n  if (claims.iss !== ISSUER) return null;\n  return claims;\n}\n", False),
            ("function load(req, token) {\n  const claims = jwt.decode(token);\n  req.user = claims;\n  return claims.iss === ISSUER;\n}\n", False),
            ("function account(token) {\n  const claims = jwt.decode(token);\n  if (claims.iss === STAFF) return staffAccount;\n"
             "  return false;\n}\n", False),
        ):
            with self.subTest(source=source):
                found = [f.severity for f in hits(self._scan({"src/auth.js": head + source}), "PSC-AUTHN-001")]
                self.assertEqual(["low"] if peek else ["critical"], found)

    def test_reading_when_a_held_token_expires_is_not_critical(self):
        py, js = "import time\nimport jwt\nUNVERIFIED = {'verify_signature': False}\n", "import { decodeJwt } from 'jose';\nimport jwt from 'jsonwebtoken';\n"
        for path, source, peek in (
            ("a.py", "def expired(self) -> bool:\n    return jwt.decode(self.token, options=UNVERIFIED)['exp'] < time.time() + 30\n", True),
            ("a.py", "def expired(token):\n    payload = jwt.decode(token, options=UNVERIFIED)\n    return payload['exp'] < time.time()\n", True),
            ("a.py", "def load(self, token):\n    claims = jwt.decode(token, options=UNVERIFIED)\n    self.expires_at = claims['exp']\n"
             "    self.issued_at = claims.get('iat', 0)\n", True),
            ("a.py", "def expiry(token):\n    return jwt.decode(token, options=UNVERIFIED)['exp']\n", True),
            # The unverified expiry is the whole check.
            ("a.py", "def is_valid(token):\n    return jwt.decode(token, options=UNVERIFIED)['exp'] > time.time()\n", False),
            ("a.py", "def load(self, token):\n    claims = jwt.decode(token, options=UNVERIFIED)\n    self.expires_at = claims['exp']\n"
             "    self.user = claims['sub']\n", False),
            ("a.py", "def current(token):\n    claims = jwt.decode(token, options=UNVERIFIED)\n    if claims['exp'] < time.time():\n"
             "        raise Expired()\n    return claims\n", False),
            ("a.ts", "export function isExpired(token: string) {\n  const { exp } = decodeJwt(token);\n  return !exp || exp * 1000 < Date.now();\n}\n", True),
            ("a.ts", "export const expiry = (t: string) => {\n  const { exp, iat: issued } = jwt.decode(t) as JwtPayload;\n  return [exp, issued];\n};\n", True),
            ("a.ts", "export function expiresAt(t) {\n  return (jwt.decode(t) as JwtPayload)?.exp;\n}\n", True),
            ("a.ts", "export function stale(t) {\n  const claims = jwt.decode(t);\n  if (!claims || typeof claims === 'string') return true;\n"
             "  return claims.exp < now();\n}\n", True),
            ("a.ts", "export function isValidToken(t) {\n  return jwt.decode(t).exp > now();\n}\n", False),
            ("a.ts", "export function load(t) {\n  const { exp, sub } = decodeJwt(t);\n  return exp > now() ? sub : null;\n}\n", False),
            ("a.ts", "export function load(t) {\n  const claims = jwt.decode(t);\n  if (claims.exp < now()) return null;\n  return claims.sub;\n}\n", False),
            ("a.ts", "export function load(t) {\n  const claims = jwt.decode(t);\n  if (claims.exp < now()) return null;\n  signIn(claims);\n}\n", False),
            ("a.ts", "export function load(t) {\n  const claims = jwt.decode(t);\n  if (claims.sub === OWNER) return claims.exp;\n"
             "  return 0;\n}\n", False),
            ("a.ts", "export function load(t) {\n  const claims = jwt.decode(t);\n  if (claims.exp < now()) return null;\n"
             "  return claims || null;\n}\n", False),
            ("a.ts", "export function load(t) {\n  const { exp, ...claims } = decodeJwt(t);\n  return claims;\n}\n", False),
        ):
            with self.subTest(source=source):
                found = hits(self._scan({path: (py if path == "a.py" else js) + source}), "PSC-AUTHN-001")
                self.assertEqual(["low"] if peek else ["critical"], [f.severity for f in found])
                if peek:
                    self.assertIn("expires", found[0].message)

    def test_claims_read_to_choose_the_verifier(self):
        head = "from jose import jwt\n"
        for source, reported in (
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    verifier = self.verifiers[claims['iss']]\n"
             "    return verifier.verify(token)\n", False),
            ("def read(self, token):\n    issuer = jwt.get_unverified_claims(token).get('iss')\n    keys = self.jwks.for_issuer(issuer)\n"
             "    return self.validator.validate_token(token, keys)\n", False),
            ("def read(self, credentials):\n    claims = jwt.get_unverified_claims(credentials.token)\n    env = pick_environment(claims)\n"
             "    user = env.client.verify_id_token(credentials.token)\n    return user\n", False),
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n"
             "    return self.codec.decode(token, self.keys[claims['iss']])\n", False),
            ("def read(self, token):\n    issuer = jwt.get_unverified_claims(token)['iss']\n"
             "    return self.clients[issuer].get_verified_claims(token)\n", False),
            ("async def read(self, token):\n    issuer = jwt.get_unverified_claims(token)['iss']\n"
             "    return await in_thread(lambda: self.clients[issuer].verifyToken(token))\n", False),
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    given = {'token': token, 'key': find_key(claims)}\n"
             "    return _decode_jwt(**given)\n", False),
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    given = {'token': token}\n"
             "    return _decode_jwt(**given), find_key(claims)\n", True),
            # A name that only mentions a verification, and one that another function may never make.
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    self.cache.mark_verified(token)\n"
             "    return self.keys[claims['iss']]\n", True),
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    if not self.session.is_authenticated(token):\n"
             "        raise Denied()\n    return self.keys[claims['iss']]\n", True),
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    self.skip_verify(token)\n"
             "    return self.keys[claims['iss']]\n", True),
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    def later():\n"
             "        return self.verifier.verify(token)\n    return self.keys[claims['iss']]\n", True),
            # Nothing verifies this token, or not after the claims were read.
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    self.codec.decode(token)\n"
             "    return self.users[claims['sub']]\n", True),
            ("def read(self, token):\n    issuer = jwt.get_unverified_claims(token)['iss']\n"
             "    return jwt.decode(token, self.keys[issuer], options={'verify_signature': False})\n", 2),
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    return self.verifiers[claims['iss']]\n", True),
            ("def read(self, token, other):\n    claims = jwt.get_unverified_claims(token)\n    self.verifier.verify(other)\n"
             "    return claims['iss']\n", True),
            ("def read(self, token):\n    self.verifier.verify(token)\n    token = self.refresh()\n    claims = jwt.get_unverified_claims(token)\n"
             "    return self.keys[claims['iss']]\n", True),
            # Verified or not, what the function gives out or looks up is the unverified copy.
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    self.verifier.verify(token)\n    return claims\n", True),
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    self.user = claims['sub']\n"
             "    return self.verifier.verify(token)\n", True),
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    user = load_user(claims['sub'])\n"
             "    self.verifier.verify(token)\n    return user\n", True),
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    self.verifier.verify(token)\n"
             "    return User.from_claims(claims)\n", True),
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    self.check.validate_format(token)\n"
             "    return self.keys[claims['iss']]\n", True),
            # The issuer itself may go anywhere.
            ("def read(self, token):\n    claims = jwt.get_unverified_claims(token)\n    self.issuer = claims['iss']\n"
             "    return self.verifier.verify(token), claims['iss']\n", False),
        ):
            with self.subTest(source=source):
                self.assertEqual(reported, len(hits(self._scan({"app/auth.py": head + source}), "PSC-AUTHN-001")))

    def test_live_stripe_key_is_critical_and_redacted(self):
        secret = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
        result = self._scan({"src/pay.ts": f"const stripe = new Stripe('{secret}');\n"})
        f = hits(result, "PSC-AUTHN-005")[0]
        self.assertEqual("critical", f.severity)
        self.assertNotIn(secret, f.location.snippet)
        self.assertNotIn(secret, f.message)

    def test_missing_audience_on_self_issued_tokens_is_low_confidence(self):
        verify = """
            import jwt from 'jsonwebtoken';
            export const requireAuth = (req) => { req.user = jwt.verify(token, SECRET, { algorithms: ['HS256'] }); };
            """
        own = hits(self._scan({"src/auth.ts": verify + "export const issue = (id) => jwt.sign({ id }, SECRET);\n"}),
                   "PSC-AUTHN-003")
        self.assertEqual(["low"], [f.confidence for f in own])
        self.assertIn("mints its own tokens", " ".join(own[0].assumptions))
        foreign = hits(self._scan({"src/auth.ts": verify}), "PSC-AUTHN-003")
        self.assertEqual(["medium"], [f.confidence for f in foreign])
        shared = hits(self._scan({"src/auth.ts": verify + "export const issue = (id) => jwt.sign({ id }, SECRET, { audience: 'api' });\n"}),
                      "PSC-AUTHN-003")
        self.assertEqual(["medium"], [f.confidence for f in shared])

    def test_python_libraries_refuse_a_foreign_audience(self):
        for source in ("import jwt\ndef claims(t, key):\n    return jwt.decode(t, key, algorithms=['RS256'])\n",
                       "from jose import jwt\ndef claims(t, key):\n    return jwt.decode(t, key, algorithms=['RS256'])\n"):
            with self.subTest(source=source):
                found = hits(self._scan({"app/auth.py": source}), "PSC-AUTHN-003")
                self.assertEqual([("medium", "low")], [(f.severity, f.confidence) for f in found])
                self.assertIn("a token without an `aud` claim", found[0].message)
        disabled = "import jwt\ndef claims(t, key):\n    return jwt.decode(t, key, algorithms=['RS256'], options={'verify_aud': False})\n"
        found = hits(self._scan({"app/auth.py": disabled}), "PSC-AUTHN-003")
        self.assertEqual(["high"], [f.confidence for f in found])
        self.assertIn("accepts tokens minted for any audience", found[0].message)

    def test_unpinned_algorithms_name_the_right_advisories(self):
        f = hits(self._scan({"src/auth.ts": "import jwt from 'jsonwebtoken';\nexport const v = (t) => jwt.verify(t, KEY);\n"}),
                 "PSC-AUTHN-002")[0]
        self.assertRegex(f.message, r"unsigned tokens[^;]*CVE-2022-23540")
        self.assertRegex(f.message, r"key confusion, CVE-2022-23541")

    def test_wildcard_origin_with_credentials_is_low(self):
        result = self._scan({"src/app.ts": "app.use(cors({ origin: '*', credentials: true }));\n"})
        self.assertEqual("low", hits(result, "PSC-AUTHN-019")[0].severity)

    def test_nextjs_advisory_requires_auth_middleware(self):
        files = {
            "package.json": '{"dependencies": {"next": "14.1.0"}}',
            "middleware.ts": """
                import { NextResponse } from 'next/server';
                export function middleware(req) {
                  if (!req.cookies.get('session')) return NextResponse.redirect(new URL('/login', req.url));
                }
                export const config = { matcher: ['/dashboard/:path*'] };
                """,
        }
        f = hits(self._scan(files), "PSC-AUTHN-020")
        self.assertEqual(1, len(f))
        self.assertIn("CVE-2025-29927", f[0].message)

    def test_a_range_that_allows_the_fixed_version_is_medium(self):
        def confidence(files):
            found = hits(self._scan(files), "PSC-AUTHN-020")
            return [(f.confidence, bool(f.assumptions)) for f in found]

        def npm(spec, lock=None, name="jsonwebtoken"):
            files = {"package.json": '{\n  "dependencies": {\n    "%s": "%s"\n  }\n}\n' % (name, spec)}
            if lock:
                files["package-lock.json"] = '{"packages": {"node_modules/%s": {"version": "%s"}}}' % (name, lock)
            return files
        for spec, lock, expected in (
            ("8.5.1", None, [("high", False)]), ("^8.5.1", None, [("high", False)]), ("~8.5.0", None, [("high", False)]),
            ("8.x", None, [("high", False)]), (">=8.5.0", None, [("medium", True)]), (">=8.5.0 <9.0.0", None, [("high", False)]),
            (">=8.5.0 <10", None, [("medium", True)]), ("^8.5.1 || ^9.0.0", None, [("medium", True)]),
            (">=8.5.0", "8.5.1", [("high", False)]), (">=8.5.0", "9.0.2", []),
        ):
            with self.subTest(spec=spec, lock=lock):
                self.assertEqual(expected, confidence(npm(spec, lock)))
        middleware = {"middleware.ts": "export function middleware(req) { if (!req.cookies.get('session')) return redirect('/login'); }\n"}
        for spec, expected in (("14.1.0", [("high", False)]), ("^14.1.0", [("medium", True)]), ("~14.1.0", [("high", False)]),
                               ("~14.2.0", [("medium", True)]), ("14.x", [("medium", True)])):
            with self.subTest(next=spec):
                self.assertEqual(expected, confidence({**npm(spec, name="next"), **middleware}))
        for line, expected in (("pyjwt==2.3.0", [("high", False)]), ("pyjwt~=2.3", [("medium", True)]),
                               ("pyjwt~=2.3.0", [("high", False)]), ("pyjwt>=2.0,<3", [("medium", True)]),
                               ("pyjwt>=2.0,<2.4", [("high", False)])):
            with self.subTest(line):
                self.assertEqual(expected, confidence({"requirements.txt": line + "\n"}))
        self.assertEqual([("medium", True)], confidence(
            {"pyproject.toml": '[tool.poetry.dependencies]\npyjwt = "^2.3.0"\n'}))

    def test_a_range_is_read_in_every_form_a_manifest_gives_it(self):
        pinned = {"app/auth.py": "from jose import jwt\ndef read(t):\n    return jwt.decode(t, KEY, algorithms=['RS256'], audience='api')\n"}
        listed = '[project]\nname = "x"\ndependencies = [\n    "fastapi",\n    "python-jose%s",\n]\n'
        table = "[tool.poetry.dependencies]\npython = '^3.11'\npython-jose = %s\n"
        reaches, pinned_low = ("medium", "allows 3.3"), ("high", "python-jose 3.3.0 is affected")
        never = ("high", "No fixed version is within the declared range")
        for path, text, line, (confidence, words) in (
            ("pyproject.toml", listed % " >=3.3.0,<4", 5, reaches),
            ("pyproject.toml", listed % "~=3.3", 5, reaches),
            ("pyproject.toml", listed % "~=3.3.0", 5, never),
            ("pyproject.toml", listed % ">=3.3.0,<=3.4.0", 5, reaches),
            ("pyproject.toml", listed % ">=3.3.0,<3.4", 5, never),
            ("pyproject.toml", listed % "==3.3.0", 5, pinned_low),
            ("pyproject.toml", '[project]\ndependencies = ["fastapi", "python-jose>=3.3.0"]\n', 2, reaches),
            ("pyproject.toml", '[project]\ndependencies = [\n    # "python-jose==3.3.0",\n    "python-jose>=3.3.0",\n]\n', 4, reaches),
            ("pyproject.toml", table % '"^3.3.0"', 3, reaches),
            ("pyproject.toml", table % '{version = "^3.3.0", extras = ["cryptography"]}', 3, reaches),
            ("pyproject.toml", table % '{version = "3.3.0", extras = ["cryptography"]}', 3, pinned_low),
            ("pyproject.toml", table % '"3.3.0"', 3, pinned_low),
            ("requirements.txt", "fastapi\npython_jose[cryptography]>=3.3.0  # later: python-jose==3.5.0\n", 2, reaches),
            ("requirements.txt", "python-jose==3.3.0; python_version < '3.12'\n", 1, pinned_low),
            ("setup.cfg", "[options]\ninstall_requires =\n    python-jose>=3.3.0,<4\n", 3, reaches),
        ):
            with self.subTest(path=path, text=text):
                found = hits(self._scan({**pinned, path: text}), "PSC-AUTHN-020")
                self.assertEqual([(confidence, line)], [(f.confidence, f.location.line) for f in found])
                self.assertIn(words, found[0].message)
                self.assertEqual(confidence == "medium", bool(found[0].assumptions))
                if confidence == "medium":
                    self.assertNotIn("python-jose 3.3.0 is", found[0].message, "3.3.0 is the lower bound, not what is installed")

    def test_a_locked_version_decides_instead_of_the_declared_range(self):
        pinned_algorithms = {"app/a.py": "from jose import jwt\ndef f(t):\n    return jwt.decode(t, KEY, algorithms=['RS256'], audience='a', issuer='b')\n"}
        pyproject = '[project]\nname = "x"\ndependencies = [\n    "python-jose%s",\n]\n'
        pipfile = '[packages]\npython-jose = "%s"\n'
        package = '{\n  "dependencies": {\n    "jsonwebtoken": "%s"\n  }\n}\n'

        def toml(version):
            return f'version = 1\n\n[[package]]\nname = "python-jose"\nversion = "{version}"\n'

        def pnpm(version):
            return f"lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      jsonwebtoken:\n        specifier: ^8.5.1\n        version: {version}\n"

        def scan(files):
            return [(f.severity, f.confidence, f.location.line, f.message.split(" by ")[0]) for f in hits(self._scan(files), "PSC-AUTHN-020")]
        python, node = "python-jose 3.3.0 is affected", "jsonwebtoken 8.5.1 is affected"
        for files, locked in (
            ({"pyproject.toml": pyproject % " >=3.3.0,<4", "uv.lock": toml("3.3.0")}, (4, python)),
            ({"pyproject.toml": pyproject % ">=3.0,<4", "poetry.lock": toml("3.3.0")}, (4, python)),
            ({"Pipfile": pipfile % ">=3.3.0", "Pipfile.lock": '{"default": {"python-jose": {"version": "==3.3.0"}}}'}, (2, python)),
            ({"package.json": package % "^8.5.1", "pnpm-lock.yaml": pnpm("8.5.1")}, (3, node)),
            ({"package.json": package % ">=8.5.1", "yarn.lock": 'jsonwebtoken@>=8.5.1:\n  version "8.5.1"\n'}, (3, node)),
            # The lockfile of a workspace, one directory above.
            ({"api/pyproject.toml": pyproject % ">=3.3.0", "uv.lock": toml("3.3.0")}, (4, python)),
            # A range that cannot reach the fix is affected whatever is locked, and the locked version is named.
            ({"pyproject.toml": pyproject % ">=3.2.0,<3.4", "uv.lock": toml("3.3.0")}, (4, python)),
        ):
            with self.subTest(affected=files):
                self.assertEqual([("high", "high", *locked)], scan({**pinned_algorithms, **files}))
        for files in (
            {"pyproject.toml": pyproject % " >=3.3.0,<4", "uv.lock": toml("3.5.0")},
            {"pyproject.toml": pyproject % ">=3.3.0", "poetry.lock": toml("3.4.0")},
            {"Pipfile": pipfile % ">=3.3.0", "Pipfile.lock": '{"default": {"python-jose": {"version": "==3.5.0"}}}'},
            {"package.json": package % ">=8.5.1", "pnpm-lock.yaml": pnpm("9.0.2")},
            {"package.json": package % ">=8.5.1", "package-lock.json": '{"packages": {"node_modules/jsonwebtoken": {"version": "9.0.2"}}}'},
        ):
            with self.subTest(fixed=files):
                self.assertEqual([], scan({**pinned_algorithms, **files}))
        # A lockfile that does not list the package says nothing about it.
        for lock in ({}, {"uv.lock": toml("3.3.0").replace("python-jose", "other")}, {"uv.lock": "not a lockfile"}):
            with self.subTest(lock=lock):
                self.assertEqual([("high", "medium", 4, "The declared range `>=3.3.0,<4` of python-jose allows 3.3.0, which is affected")],
                                 scan({**pinned_algorithms, "pyproject.toml": pyproject % " >=3.3.0,<4", **lock}))

    def test_the_range_is_the_one_the_version_was_read_from(self):
        package = '{\n  "peerDependencies": {\n    "jsonwebtoken": ">=7"\n  },\n  "dependencies": {\n    "jsonwebtoken": "^8.5.1"\n  }\n}\n'
        found = hits(self._scan({"package.json": package, "src/a.ts": "import jwt from 'jsonwebtoken';\n"}), "PSC-AUTHN-020")
        self.assertEqual([("high", 6)], [(f.confidence, f.location.line) for f in found])
        self.assertIn("No fixed version is within the declared range `^8.5.1`", found[0].message)

    def test_a_range_cannot_avoid_an_advisory_without_a_fix(self):
        found = hits(self._scan({
            "pyproject.toml": '[project]\ndependencies = [\n    "python-jose >=3.3.0,<4",\n]\n',
            "app/auth.py": "from jose import jwt\ndef read(t):\n    return jwt.decode(t, KEY, audience='api')\n"}), "PSC-AUTHN-020")
        self.assertEqual(["high"], [f.confidence for f in found])
        self.assertIn("no fixed release", found[0].message)
        self.assertIn("It also allows 3.3.0, which is affected by CVE-2024-33663", found[0].message)

    def test_nextjs_middleware_is_found_next_to_its_own_manifest(self):
        app = {"package.json": '{"private": true}', "apps/web/package.json": '{"dependencies": {"next": "14.1.0"}}'}
        for path in ("apps/web/middleware.ts", "apps/web/src/middleware.ts"):
            with self.subTest(path):
                f = hits(self._scan({**app, path: "export { auth as middleware } from '@/auth';\n"}), "PSC-AUTHN-020")
                self.assertEqual(["apps/web/package.json"], [x.location.path for x in f])
        self.assertEqual([], hits(self._scan({**app, "apps/api/middleware.ts": "export { auth as middleware } from '@/auth';\n"}),
                                  "PSC-AUTHN-020"))

    def found(self, rule_id, *files_or_js, **kwargs):
        """Findings of one rule for a JavaScript source or a file mapping."""
        files = files_or_js[0] if isinstance(files_or_js[0], dict) else {"src/app.js": files_or_js[0]}
        return hits(self._scan(files), rule_id)

    def test_csrf_cookies_must_be_readable_but_secure(self):
        for source in ({"a.js": "res.cookie('XSRF-TOKEN', t, { httpOnly: false, secure: true });\n"},
                       {"a.js": "app.use(csrf({ cookie: { key: 'XSRF-TOKEN', httpOnly: false } }));\n"},
                       {"a.py": "def f(response, t):\n    response.set_cookie('csrf_token', t, secure=True, httponly=False)\n"}):
            with self.subTest(source):
                self.assertEqual([], self.found("PSC-AUTHN-006", source))
        for source in ({"a.js": "res.cookie('XSRF-TOKEN', t, { httpOnly: false, secure: false });\n"},
                       {"a.js": "res.cookie('session', t, { httpOnly: false });\n"},
                       {"a.py": "def f(response, t):\n    response.set_cookie('csrf_token', t, secure=False)\n"},
                       {"a.py": "def f(response, t):\n    response.set_cookie(key='session_id', value=t, httponly=False)\n"},
                       {"a.py": "app.add_middleware(SessionMiddleware, secret_key=KEY, https_only=False)\n"}):
            with self.subTest(source):
                self.assertEqual(1, len(self.found("PSC-AUTHN-006", source)))
        for source in ({"a.js": "res.cookie('theme', t, { httpOnly: false });\n"},
                       {"a.py": "def f(response, t):\n    response.set_cookie('theme', t, httponly=False)\n"}):
            with self.subTest(source):
                self.assertEqual([], self.found("PSC-AUTHN-006", source))

    def test_identity_headers_removed_or_checked(self):
        self.assertEqual([], self.found("PSC-AUTHN-010", "app.use((req, res, next) => { delete req.headers['x-user-id']; next(); });\n"))
        self.assertEqual([], self.found("PSC-AUTHN-010", {"a.py": "def strip(request):\n    del request.headers['x-user-id']\n"}))
        tenant = ("async function tenant(req, res, next) {\n  const orgId = req.headers['x-org-id'];\n  %s\n  req.orgId = orgId;\n"
                  "  next();\n}\n")
        member = "const m = await prisma.membership.findFirst({ where: { orgId, userId: req.user.id } });\n  if (!m) return res.status(403).end();"
        checked = self.found("PSC-AUTHN-010", tenant % member)
        self.assertEqual(["low"], [f.confidence for f in checked])
        self.assertTrue(checked[0].assumptions)
        self.assertEqual(["high"], [f.confidence for f in self.found("PSC-AUTHN-010", tenant % "")])
        user = self.found("PSC-AUTHN-010", (tenant % member).replace("x-org-id", "x-user-id"))
        self.assertEqual(["high"], [f.confidence for f in user], "a membership lookup does not prove who the user is")

    def test_identity_headers_are_read_from_the_request(self):
        for path, line, reported in (
            ("a.js", "app.use(cors({ allowedHeaders: ['X-Tenant-Id', 'Authorization'] }));", False),
            ("a.js", "const requestHeaders = ['x-user-id'];", False),
            ("a.js", "for (const header of ['x-user-id']) log(header);", False),
            ("a.js", "const id = res.headers.get('x-user-id');", False),
            ("a.js", "const id = upstreamResponse.headers['x-user-id'];", False),
            ("a.js", "const r = await fetch(url);\nconst id = r.headers.get('x-tenant-id');", False),
            ("a.js", "res.header('X-User-Id', user.id);", False),
            ("a.py", "app.add_middleware(CORSMiddleware, allow_headers=['X-User-Id', 'Authorization'])", False),
            ("a.py", "r = requests.get(url)\nuser = r.headers['x-user-id']", False),
            ("a.py", "user = response.headers.get('x-user-id')", False),
            ("a.js", "const id = req.headers['x-user-id'];", True),
            ("a.js", "const id = req.headers?.['x-user-id'];", True),
            ("a.js", "const id = req.headers\n  ['x-user-id'];", True),
            ("a.js", "const id = headers()['x-user-id'];", True),
            ("a.js", "const id = request.headers.get('x-user-id');", True),
            ("a.js", "const id = req.get('x-user-id');", True),
            ("a.js", "const r = req;\nconst id = r.headers.get('x-tenant-id');", True),
            ("a.py", "user = request.headers['x-user-id']", True),
            ("a.py", "user = request.headers.get('x-user-id')", True),
        ):
            with self.subTest(line=line):
                self.assertEqual(reported, bool(hits(self._scan({path: line + "\n"}), "PSC-AUTHN-010")))

    def test_tls_verification_is_judged_on_http_calls(self):
        for code in ("requests.get(URL, verify=False)", "httpx.Client(verify=False)", "httpx.AsyncClient(\n    verify=False,\n)",
                     "session.request('GET', URL, verify=False)", "self.client.post(URL, verify=False)",
                     "boto3.client('s3', verify=False)", "session.verify = False", "requests.Session().verify = False",
                     "ctx = ssl._create_unverified_context()", "ctx.verify_mode = ssl.CERT_NONE"):
            with self.subTest(code):
                self.assertEqual(1, len(self.found("PSC-AUTHN-014", {"a.py": code + "\n"})))
        for code in ("jwt.decode(\n    token,\n    key,\n    verify=False,\n)", "img.load(verify=False)",
                     "def save(img, verify=False):\n    return img", "def process(path, verify: bool = False):\n    return path",
                     "requests.get(URL, verify=True)"):
            with self.subTest(code):
                self.assertEqual([], self.found("PSC-AUTHN-014", {"a.py": code + "\n"}))

    def test_expiry_that_may_come_from_elsewhere_is_low_confidence(self):
        head = "const jwt = require('jsonwebtoken');\n"
        cases = (
            ({"a.js": head + "exports.issue = (u) => jwt.sign(buildPayload(u), KEY);\n"}, "low"),
            ({"a.js": head + "exports.issue = (u) => { const claims = buildClaims(u); return jwt.sign(claims, KEY); };\n"}, "low"),
            ({"a.js": head + "const { jwtOptions } = require('./config');\nexports.issue = (u) => jwt.sign({ id: u.id }, KEY, jwtOptions);\n"}, "low"),
            ({"a.py": "import jwt\nfrom claims import build_claims\ndef issue(user):\n    claims = build_claims(user)\n"
                      "    return jwt.encode(claims, KEY, algorithm='HS256')\n"}, "low"),
            ({"a.py": "import jwt\ndef issue(user):\n    return jwt.encode(build_claims(user), KEY, algorithm='HS256')\n"}, "low"),
            ({"a.js": head + "exports.issue = (u) => jwt.sign({ id: u.id }, KEY);\n"}, "high"),
            ({"a.js": head + "exports.issue = (u) => jwt.sign({ id: u.id }, KEY, { algorithm: 'HS256' });\n"}, "medium"),
            ({"a.py": "import jwt\ndef issue(user):\n    claims = {'sub': user.id}\n    return jwt.encode(claims, KEY)\n"}, "high"),
            ({"a.js": "import { SignJWT } from 'jose';\nexport const t = new SignJWT({ id }).setProtectedHeader({ alg }).sign(key);\n"}, "high"),
        )
        for files, confidence in cases:
            with self.subTest(files):
                f = self.found("PSC-AUTHN-016", files)
                self.assertEqual([confidence], [x.confidence for x in f])
                self.assertEqual(confidence == "low", bool(f[0].assumptions))
        self.assertEqual([], self.found("PSC-AUTHN-016", {
            "a.js": "import { SignJWT } from 'jose';\nexport const t = new SignJWT({ id }).setExpirationTime('15m').sign(key);\n"}))

    def test_web_storage_keys_are_read_as_words(self):
        for key in ("access_token", "refreshToken", "authToken", "jwt", "id-token", "authTokens", "user.credentials", "apiKey", "auth"):
            with self.subTest(key):
                self.assertEqual(1, len(self.found("PSC-AUTHN-008", f"localStorage.setItem('{key}', v);\n")))
        for key in ("accessibility-mode", "last_refresh_at", "sessionTab", "accessedPages", "author-filter", "designTokens",
                    "csrfToken", "nextPageToken", "theme"):
            with self.subTest(key):
                self.assertEqual([], self.found("PSC-AUTHN-008", f"localStorage.setItem('{key}', v);\n"))
        self.assertEqual(1, len(self.found("PSC-AUTHN-008", "localStorage['accessToken'] = v;\n")))
        self.assertEqual(["medium"], [f.confidence for f in self.found("PSC-AUTHN-008", "localStorage.setItem(ACCESS_TOKEN_KEY, v);\n")])

    def test_token_comparisons_need_a_secret_side(self):
        for path, code in (("a.py", "if token == self.end_token:\n    pass\n"), ("a.py", "if token != prev_token:\n    pass\n"),
                           ("a.js", "if (r.nextToken === nextToken) stop();\n"), ("a.jsx", "if (token === prevToken) return null;\n"),
                           ("a.js", "if (tok.token === otherToken) {}\n")):
            with self.subTest(code):
                self.assertEqual([], self.found("PSC-AUTHN-015", {path: code}))
        for path, code in (("a.js", "if (req.headers['x-api-key'] === process.env.API_KEY) ok();\n"),
                           ("a.js", "if (signature === expected) ok();\n"),
                           ("a.py", "if token == ADMIN_TOKEN:\n    pass\n"), ("a.py", "if user.reset_token == token:\n    pass\n"),
                           ("a.py", "if token == settings.service_token:\n    pass\n"),
                           ("a.js", "if (req.query.token !== expectedToken) deny();\n")):
            with self.subTest(code):
                self.assertEqual(1, len(self.found("PSC-AUTHN-015", {path: code})))

    def test_a_first_call_that_many_open_routes_share_may_be_their_guard(self):
        head = ("import express from 'express';\nimport { gate, connectDb } from '@acme/edge';\nimport { requireAuth } from './auth';\n"
                "const app = express();\napp.get('/me', requireAuth, (req, res) => res.json(req.user));\n")
        route = ("app.delete('/things%d/:id', async (req, res) => {\n  %s\n"
                 "  await prisma.thing.delete({ where: { id: req.params.id } });\n  res.end();\n});\n")

        def express(*first):
            routes = "".join(route % (i, call) for i, call in enumerate(first))
            return [(f.confidence, " ".join(f.assumptions)) for f in hits(
                self._scan({"src/auth.ts": AUTH_TS, "src/app.ts": head + routes}), "PSC-AUTHN-011")]
        for call in ("await gate(req);", "const who = await gate(req, 'write');", "await edge.gate(req);"):
            found = express(*[call] * 4, "await audit(1);")
            self.assertEqual(["high"] + ["medium"] * 4, [c for c, _ in found], call)
            self.assertIn("gate(...)`, which 4 open routes call first", found[1][1])
        for call in ("", "await connectDb();", "await connectDb(req);", "const body = await req.json();", "logRequest(req);",
                     "const input = schema.parse(req.body);"):
            self.assertEqual({"high"}, {c for c, _ in express(*[call] * 4)}, call)
        self.assertEqual(["high", "high"], [c for c, _ in express("await gate(req);", "await gate(req);")], "two are too few to tell")

        def fastapi(first):
            routes = "".join(f"@app.delete('/things{i}/{{id}}')\ndef drop{i}(id: int, request: Request):\n    \"\"\"Drop it.\"\"\"\n"
                             f"    {first}\n    db.query(Thing).filter(Thing.id == id).delete()\n\n" for i in range(4))
            return {f.confidence for f in hits(self._scan({"app/main.py": (
                "from fastapi import Depends, FastAPI, HTTPException, Request\nfrom acme import gate\napp = FastAPI()\n"
                "def get_current_user(request: Request):\n    user = decode_token(request.headers['authorization'])\n"
                "    if user is None:\n        raise HTTPException(status_code=401)\n    return user\n"
                "@app.get('/me')\ndef me(user=Depends(get_current_user)):\n    return {}\n") + routes}), "PSC-AUTHN-011")}
        for first, expected in (("gate(request)", "medium"), ("who = gate(request)", "medium"), ("with gate(request):\n        pass", "medium"),
                                ("pass", "high"), ("log_call(request)", "high"), ("total = 1", "high")):
            with self.subTest(first=first):
                self.assertEqual({expected}, fastapi(first))

    def test_open_routes_of_an_app_whose_guards_were_mostly_not_resolved(self):
        app = ("import express from 'express';\nimport { a, b } from '@acme/edge';\nimport { requireAuth } from './auth';\n"
               "const app = express();\napp.get('/me', requireAuth, (req, res) => res.json(req.user));\n"
               "app.delete('/open/:id', async (req, res) => { await prisma.thing.delete({ where: { id: req.params.id } }); res.end(); });\n")

        def confidence(unresolved):
            routes = "".join(f"app.get('/x{i}', somebody(), (req, res) => res.json(1));\n" for i in range(unresolved))
            return [f.confidence for f in hits(self._scan({"src/auth.ts": AUTH_TS, "src/app.ts": app + routes}), "PSC-AUTHN-011")]
        self.assertEqual([["high"], ["high"], ["medium"]], [confidence(n) for n in (0, 1, 2)])

    def test_public_intake_forms_are_low_confidence(self):
        app = AUTH_TS, """
            import express from 'express';
            import { requireAuth } from './auth';
            const app = express();
            app.get('/api/me', requireAuth, (req, res) => res.json(req.user));
            app.post('%s', async (req, res) => { %s; res.end(); });
            """
        def post(path, body):
            return self.found("PSC-AUTHN-011", {"src/auth.ts": app[0], "src/app.ts": app[1] % (path, body)})
        create = "await prisma.subscriber.create({ data: { email: req.body.email } })"
        for path in ("/api/newsletter", "/api/contact", "/waitlist/join"):
            f = post(path, create)
            self.assertEqual(["low"], [x.confidence for x in f], path)
            self.assertIn("public form", f[0].assumptions[0])
        for path, body in (("/api/orders", create.replace("subscriber", "order")),
                           ("/api/contact", "await prisma.contact.deleteMany({ where: { email: req.body.email } })"),
                           ("/api/contacts", "await prisma.contact.create({ data: { email: req.body.email } })")):
            self.assertEqual(["high"], [x.confidence for x in post(path, body)], path)

    def test_csrf_exempt_in_urlconf(self):
        urls = ("from django.urls import path\nfrom django.views.decorators.csrf import csrf_exempt\nfrom . import views\n"
                "urlpatterns = [path('transfer/', csrf_exempt(views.transfer))]\n")
        view = ("from django.contrib.auth.decorators import login_required\n@login_required\ndef transfer(request):\n"
                "    request.user.account.delete()\n")
        f = self.found("PSC-AUTHN-007", {"bank/urls.py": urls, "bank/views.py": view})
        self.assertEqual([("bank/urls.py", "high")], [(x.location.path, x.confidence) for x in f])
        self.assertEqual([], self.found("PSC-AUTHN-007", {
            "bank/urls.py": urls, "bank/views.py": "def transfer(request):\n    Ping.objects.create(ip=request.META['REMOTE_ADDR'])\n"}))

    def test_csrf_protection_removed_from_the_stack(self):
        stack = ("MIDDLEWARE = [\n    'django.contrib.sessions.middleware.SessionMiddleware',\n%s"
                 "    'django.contrib.auth.middleware.AuthenticationMiddleware',\n]\n")
        csrf = "    'django.middleware.csrf.CsrfViewMiddleware',\n"
        self.assertEqual(1, len(self.found("PSC-AUTHN-007", {"acme/settings.py": stack % ""})))
        self.assertEqual([], self.found("PSC-AUTHN-007", {"acme/settings.py": stack % csrf}))
        self.assertEqual([], self.found("PSC-AUTHN-007", {
            "acme/settings.py": (stack % "").replace("'django.contrib.sessions.middleware.SessionMiddleware'", "'acme.Mw'")}))
        self.assertEqual(1, len(self.found("PSC-AUTHN-007", {"app.py": "app.config['WTF_CSRF_ENABLED'] = False\n"})))
        self.assertEqual(1, len(self.found("PSC-AUTHN-007", {
            "auth.py": "class A(SessionAuthentication):\n    def enforce_csrf(self, request):\n        return\n"})))
        exempt = "from django.views.decorators.csrf import csrf_exempt\n@csrf_exempt\ndef %s(request):\n    %s\n    request.user.save()\n"
        for name, line in (("github_webhook", "pass"), ("api", "token = request.META['HTTP_AUTHORIZATION']"),
                           ("pay", "stripe.Webhook.construct_event(request.body, sig, KEY)")):
            with self.subTest(name):
                self.assertEqual([], self.found("PSC-AUTHN-007", {"a.py": exempt % (name, line)}))
        self.assertEqual(1, len(self.found("PSC-AUTHN-007", {"a.py": exempt % ("pay", "pass")})))

    def test_only_server_side_rate_limiting_counts(self):
        app = {"src/auth.ts": AUTH_TS, "src/app.ts": LOGIN_APP, "package.json": '{"dependencies": {"express": "4.19.2"}}'}
        for extra in ({}, {"ui/scroll.js": "import throttle from 'lodash/throttle';\nwindow.onscroll = throttle(() => {}, 100);\n"},
                      {"lib/retry.js": "export const retry = (fn, maxAttempts = 3) => fn();\n"}):
            with self.subTest(extra):
                self.assertEqual(1, len(self.found("PSC-AUTHN-017", {**app, **extra})))
        for extra in ({"src/limit.ts": "export const loginRateLimit = rateLimit({ max: 5 });\n"},
                      {"src/lockout.py": "def locked(user):\n    return user.failed_login_attempts > 5\n"},
                      {"src/app.ts": LOGIN_APP + "app.use(throttle({ max: 5 }));\n"},
                      {"acme/settings.py": "REST_FRAMEWORK = {'DEFAULT_THROTTLE_CLASSES': ['rest_framework.throttling.AnonRateThrottle']}\n"}):
            with self.subTest(extra):
                self.assertEqual([], self.found("PSC-AUTHN-017", {**app, **extra}))

    def test_a_url_fragment_does_not_leak_through_referrers(self):
        found = hits(self._scan({"src/a.js": "const u = `https://idp.example/authorize?response_type=token`;\n"}), "PSC-AUTHN-013")
        self.assertEqual(1, len(found))
        self.assertNotIn("referrer", found[0].message)

    def test_disabled_state_needs_an_oauth_client(self):
        self.assertEqual([], self.found("PSC-AUTHN-013", "import { signIn } from './oauth';\nconst x = { open: true, state: false };\n"))
        for source in ("passport.use(new OAuth2Strategy({ clientID: ID, clientSecret: S, state: false }, done));\n",
                       "const options = { authorizationURL: URL, callbackURL: CB, pkce: false };\npassport.use(new Strategy(options));\n",
                       "passport.authenticate('google', { scope: ['email'], state: false });\n"):
            with self.subTest(source):
                self.assertEqual(1, len(self.found("PSC-AUTHN-013", source)))

    def test_findings_sorted_and_fingerprint_stable_across_line_shift(self):
        files = {"src/auth.ts": """
            import jwt from 'jsonwebtoken';
            export const JWT_SECRET = process.env.JWT_SECRET || 'dev';
            export function optionalAuth(req, res, next) {
              req.user = jwt.decode(req.headers.authorization);
              next();
            }
            """}
        first = self._scan(files)
        shifted = self._scan({"src/auth.ts": "\n\n\n" + textwrap.dedent(files["src/auth.ts"])})
        self.assertEqual([f.sort_key() for f in first.findings], sorted(f.sort_key() for f in first.findings))
        self.assertEqual({f.fingerprint for f in first.findings}, {f.fingerprint for f in shifted.findings})
        self.assertTrue(all(len(f.fingerprint) == 16 for f in first.findings))

    def test_rule_exception_isolated(self):
        meta = rules.REGISTRY["PSC-AUTHN-001"][0]

        def boom(ctx):
            raise RuntimeError("kaboom")

        with mock.patch.dict(rules.REGISTRY, {"PSC-AUTHN-001": (meta, boom)}):
            result = self._scan({"src/config.ts": "export const S = process.env.JWT_SECRET || 'dev';\n"})
        self.assertTrue(any("PSC-AUTHN-001" in e and "kaboom" in e for e in result.coverage.rule_errors))
        self.assertTrue(hits(result, "PSC-AUTHN-004"))

    def test_python_constants_that_name_a_key_are_not_secrets(self):
        source = "\n".join((
            'CART_SESSION_KEY = "cart"', 'SESSION_KEY = "_auth_user_id"', 'session_key = "chat_history"',
            'CONF_CLIENT_SECRET = "client_secret"', 'CONF_SECRET_KEY = "secret_key"', 'CLIENT_SECRET_BASIC = "client_secret_basic"',
            'CLIENT_SECRET_POST = "client_secret_post"', 'PRIVATE_KEY_JWT = "private_key_jwt"',
            'app.config.update(CHECKOUT_SESSION_KEY="checkout")')) + "\n"
        self.assertEqual([], hits(self._scan({"shop/names.py": source}), "PSC-AUTHN-004"))
        for line in ('SECRET_KEY = "dev"', 'SECRET_KEY = "secret_key"', 'DJANGO_SECRET_KEY = "secret_key"', 'JWT_SECRET = "jwt_secret"',
                     'SIGNING_KEY = "changeme"', 'SIGNING_KEY = "signing_key"', 'CLIENT_SECRET = "hunter-two"', 'secret = "secret"',
                     'SESSION_KEY = "supersecret"', 'SESSION_KEY = "q8Zr41kPw0xT"', 'app.config["SECRET_KEY"] = "secret_key"',
                     'SESSION_KEY = os.getenv("SESSION_KEY", "cart")'):
            with self.subTest(line=line):
                self.assertEqual(["high"], [f.confidence for f in hits(self._scan({"app/conf.py": line + "\n"}), "PSC-AUTHN-004")])

    def test_a_config_prefix_does_not_make_a_javascript_label_a_secret(self):
        for line, reported in (("const CONF_CLIENT_SECRET = 'client_secret';", False),
                               ("const OAUTH_CLIENT_SECRET = 'client_secret';", False),
                               ("const APP_JWT_SECRET = 'jwt_secret';", True),
                               ("const CONF_CLIENT_SECRET = 'q8Zr41kPw0xT';", True)):
            with self.subTest(line=line):
                self.assertEqual(reported, bool(hits(self._scan({"src/a.ts": line + "\n"}), "PSC-AUTHN-004")))

    def test_settings_of_a_test_or_development_configuration(self):
        def found(files, rule_id):
            return [(f.location.line, f.confidence, bool(f.assumptions)) for f in hits(self._scan(files), rule_id)]

        off, insecure = "    WTF_CSRF_ENABLED = False\n", "    SESSION_COOKIE_SECURE = False\n"
        low, high = [(2, "low", True)], [(2, "high", False)]
        for name, csrf, cookie in (
            ("TestingConfig", [], low), ("TestConfig", [], low), ("DevelopmentConfig", low, low), ("LocalConfig", low, low),
            ("Config", high, high), ("ProductionConfig", high, high),
            # Words that only contain the name of an environment.
            ("LatestConfig", high, high), ("DeviceConfig", high, high), ("LocaleConfig", high, high),
        ):
            with self.subTest(name=name):
                self.assertEqual(csrf, found({"app/config.py": f"class {name}:\n{off}"}, "PSC-AUTHN-007"))
                self.assertEqual(cookie, found({"app/config.py": f"class {name}(Config):\n{insecure}"}, "PSC-AUTHN-006"))
        # A debug switch is often set in the base configuration, so it says nothing about the environment.
        self.assertEqual([(3, "high", False)], found({"app/config.py": f"class Config:\n    DEBUG = True\n{off}"}, "PSC-AUTHN-007"))
        low, high = [(1, "low", True)], [(1, "high", False)]
        for path, csrf, cookie in (("config/testing.py", [], low), ("config/development/__init__.py", low, low),
                                   ("config/production.py", high, high)):
            with self.subTest(path=path):
                self.assertEqual(csrf, found({path: off.strip() + "\n"}, "PSC-AUTHN-007"))
                self.assertEqual(cookie, found({path: insecure.strip() + "\n"}, "PSC-AUTHN-006"))

    def test_a_digest_that_a_slow_hash_takes_is_not_password_storage(self):
        js, py = "const crypto = require('crypto');\nconst bcrypt = require('bcrypt');\n", "import base64, hashlib, bcrypt\n"
        sha = "crypto.createHash('sha256').update(password).digest('base64')"
        digest = "hashlib.sha256(password.encode()).digest()"
        for path, source, reported in (
            ("a.py", f"def hash_password(password):\n    return bcrypt.hashpw(base64.b64encode({digest}), bcrypt.gensalt())\n", False),
            ("a.py", f"def hash_password(password):\n    raw = {digest}\n    encoded = base64.b64encode(raw)\n"
             "    return bcrypt.hashpw(encoded, bcrypt.gensalt())\n", False),
            ("a.py", f"def check(password, stored):\n    return bcrypt.checkpw(base64.b64encode({digest}), stored)\n", False),
            ("a.py", f"def prehash(password):\n    return base64.b64encode({digest})\ndef hash_password(password):\n"
             "    return bcrypt.hashpw(prehash(password), bcrypt.gensalt())\n", False),
            ("a.py", "def store_reset(password_reset_token):\n    return hashlib.sha256(password_reset_token.encode()).hexdigest()\n", False),
            ("a.js", f"function hashPassword(password) {{\n  const pre = {sha};\n  return bcrypt.hash(pre, 12);\n}}\n", False),
            ("a.js", f"const hashPassword = (password) => bcrypt.hash({sha}, 12);\n", False),
            ("a.js", f"const prehash = (password) => {sha};\nconst hashPassword = (password) => bcrypt.hash(prehash(password), 12);\n", False),
            ("a.js", "const { hash } = require('bcrypt');\n"
             f"function hashPassword(password) {{\n  const pre = {sha};\n  return hash(pre, 12);\n}}\n", False),
            ("a.js", "const stored = crypto.createHash('sha256').update(passwordResetToken).digest('hex');\n", False),
            # The fast hash decides, and the slow one only replaces it afterwards.
            ("a.py", "def login(user, password):\n    if user.pw == hashlib.sha256(password.encode()).hexdigest():\n"
             "        user.pw = bcrypt.hashpw(password.encode(), bcrypt.gensalt())\n", True),
            ("a.js", "function login(user, password) {\n  const old = crypto.createHash('sha256').update(password).digest('hex');\n"
             "  if (user.pw === old) user.pw = bcrypt.hashSync(password, 12);\n}\n", True),
            # A helper that is also stored without the slow hash.
            ("a.py", f"def prehash(password):\n    return {digest}\ndef save(user, password):\n    user.legacy = prehash(password)\n"
             "    user.pw = bcrypt.hashpw(prehash(password), bcrypt.gensalt())\n", True),
            ("a.py", "def store(password, reset_token):\n    return hashlib.sha256((password + reset_token).encode()).hexdigest()\n", True),
            ("a.py", f"def store(password):\n    return {digest}\n", True),
        ):
            with self.subTest(source=source):
                found = hits(self._scan({path: (js if path == "a.js" else py) + source}), "PSC-AUTHN-009")
                self.assertEqual(reported, bool(found), [f.message for f in found])

    def test_a_session_kept_in_the_cookie_has_no_id_to_fix(self):
        js = ("const express = require('express');\n{}const app = express();\napp.post('/login', async (req, res) => {{\n"
              "  const user = await check(req.body.password);\n  req.session.userId = user.id;\n  res.end();\n}});\n")
        cookie, server = "const cookieSession = require('cookie-session');\n", "const session = require('express-session');\n"
        for files, reported in (({"app.js": js.format(cookie)}, False), ({"app.js": js.format(server)}, True),
                                ({"app.js": js.format("")}, True), ({"app.js": js.format(cookie), "admin.js": js.format(server)}, True),
                                ({"app.js": js.format(cookie), "package.json": '{"dependencies": {"express-session": "1.18.0"}}'}, True)):
            with self.subTest(files=files):
                self.assertEqual(reported, bool(hits(self._scan(files), "PSC-AUTHN-018")))
        py = "{}\ndef sign_in(request):\n    check(request.form['password'])\n    request.session['user'] = 1\n"
        starlette = "from starlette.middleware.sessions import SessionMiddleware"
        for files, reported in (({"main.py": py.format(starlette)}, False),
                                ({"main.py": starlette + "\n", "views.py": py.format("")}, False),
                                ({"main.py": py.format("from starsessions import SessionMiddleware")}, True),
                                ({"main.py": py.format(starlette + "\nfrom starsessions import SessionAutoloadMiddleware")}, True),
                                ({"main.py": py.format("from django.contrib.sessions.middleware import SessionMiddleware")}, True),
                                ({"main.py": py.format("")}, True)):
            with self.subTest(files=files):
                self.assertEqual(reported, bool(hits(self._scan(files), "PSC-AUTHN-018")))

    def test_standard_labels(self):
        self.assertEqual("OWASP ASVS v5.0.0-8.2.2", standards.label("asvs:8.2.2"))
        self.assertEqual("CWE-639", standards.label("cwe:639"))
        self.assertTrue(standards.REFS["cwe:639"].url.startswith("https://cwe.mitre.org/"))


class UnauthenticatedChanges(unittest.TestCase):
    """PSC-AUTHN-011 reports a change that nobody has to log in for, and not one that is checked in another way."""

    SAVE = "await prisma.note.create({ data: { text: 'x' } });"
    NEXT = {"app/api/notes/route.ts": f"export async function POST(req) {{\n  {SAVE}\n  return Response.json({{}});\n}}\n"}

    def found(self, files):
        return [f.entrypoint for f in hits(scan_files(files), "PSC-AUTHN-011")]

    def express(self, setup, body=""):
        return {"app.js": f"const express = require('express');\nconst app = express();\n{setup}\napp.post('/notes', async (req, res) => {{\n  {body}{self.SAVE}\n  res.end();\n}});\n"}

    def test_next_middleware(self):
        mw = "import { NextResponse } from 'next/server';\nexport function middleware(req) {\n  if (%s!req.cookies.get('session')) return NextResponse.redirect(new URL('/login', req.url));\n  return NextResponse.next();\n}\n"
        nested = {"src/" + path: text for path, text in self.NEXT.items()}
        for files in ({**self.NEXT, "middleware.ts": mw % ""}, {**nested, "src/middleware.ts": mw % ""}, {**self.NEXT, "middleware.ts": mw % "req.nextUrl.pathname !== '/login' && "}):
            self.assertEqual([], self.found(files))
        self.assertEqual(["POST /api/notes"], self.found({**self.NEXT, "middleware.ts": mw % "req.nextUrl.pathname.startsWith('/dashboard') && "}))

    def test_a_secret_in_a_header(self):
        for check, expected in (("if (req.headers['x-api-key'] !== process.env.API_KEY) return res.status(401).end();\n  ", []), ("if (!req.headers['x-api-key']) return res.status(401).end();\n  ", ["POST /notes"])):
            self.assertEqual(expected, self.found(self.express("", check)))

    def test_middleware_that_lets_guests_through(self):
        guest = "app.use(async (req, res, next) => {\n  const session = await getSession(req);\n  if (!session) { req.user = null; %s }\n  req.user = session.user; next();\n});"
        self.assertEqual(["POST /notes"], self.found(self.express(guest % "return next();")))
        self.assertEqual([], self.found(self.express(guest % "return res.status(401).end();")))
        self.assertEqual(["POST /notes"], self.found(self.express("app.use(optionalAuth);")))


class StubHandlers(unittest.TestCase):
    """Only a handler whose own body does nothing but refuse is a stub."""

    NEST = """
        import {{ Controller, Delete, Param, Patch, Body, NotFoundException }} from '@nestjs/common';
        import {{ ApiResponse }} from '@nestjs/swagger';
        @Controller('users')
        export class UsersController {{
          @Patch(':id')
          @ApiResponse({{ status: 404, description: 'User not found', type: () => ErrorDto }})
          changeRole(@Param('id') id: string, @Body('role') role: string) {{ {body} }}
        }}
        """

    def found(self, files):
        return hits(scan_files(files), "PSC-AUTHN-011")

    def test_documented_404_does_not_hide_a_handler(self):
        nest = {"package.json": '{"dependencies": {"@nestjs/common": "10.4.0"}}'}
        for body, count in (("return this.usersService.changeRole(id, role);", 1), ("throw new NotFoundException();", 0)):
            self.assertEqual(count, len(self.found({**nest, "src/users.controller.ts": self.NEST.format(body=body)})), body)
        for options, body, count in (
            ("{ schema: { response: { 404: errorSchema } } }, ", "{ await suspendTenant(request.params.id); return reply.code(204).send(); }", 1),
            ("{ errorHandler: (e, r, reply) => reply.code(404).send() }, ", "{ await suspendTenant(request.params.id); }", 1),
            ("{ schema: { response: { 404: errorSchema } } }, ", "{ return reply.code(410).send(); }", 0),
            ("", "reply.code(410).send()", 0),
        ):
            route = f"const app = require('fastify')();\napp.post('/tenants/:id', {options}async (request, reply) => {body});\n"
            self.assertEqual(count, len(self.found({"package.json": '{"dependencies": {"fastify": "4.28.0"}}', "app.js": route})), route)

    def test_python_stub_under_a_decorator(self):
        flask = "from flask import Flask, abort\napp = Flask(__name__)\n@app.route('/admin/export', methods=['DELETE'])\ndef export():\n    "
        fastapi = "from fastapi import FastAPI, HTTPException\napp = FastAPI()\n@app.delete('/admin/export')\ndef export():\n    "
        for source, count in (
            (flask + "abort(410)\n", 0), (fastapi + "raise HTTPException(410)\n", 0),
            (flask + "purge_exports()\n", 1), (flask + "abort(410, purge_exports())\n", 1),
            (fastapi + "raise HTTPException(404, detail=purge_exports())\n", 1), (fastapi + "raise HTTPException(500)\n", 1),
        ):
            self.assertEqual(count, len(self.found({"app.py": source})), source)


class KeysAsBytes(unittest.TestCase):
    def test_a_literal_inside_a_conversion(self):
        code = "const jwt = require('jsonwebtoken');\njwt.sign({ id }, %s, { expiresIn: '1h' });\n"
        for key, expected in (("Buffer.from('made-up-signing-value-123', 'utf8')", 1), ("new TextEncoder().encode('made-up-signing-value-123')", 1),
                              ("crypto.createSecretKey('made-up-signing-value-123', 'utf8')", 1), ("Buffer.from(process.env.JWT_KEY, 'base64')", 0), ("keyFrom('made-up-signing-value-123')", 0)):
            with self.subTest(key=key):
                found = hits(scan_files({"app.js": code % key}), "PSC-AUTHN-004")
                self.assertEqual(expected, len(found))
                self.assertNotIn("made-up-signing-value-123", str([f.to_dict() for f in found]))


class HooksOnAPath(unittest.TestCase):
    def test_express_middleware_that_checks_some_paths(self):
        app = ("const app = require('express')();\napp.use((req, res, next) => {\n  if (%sreq.headers['x-api-key'] !== process.env.API_KEY) return res.sendStatus(401);\n  next();\n});\n"
               "app.post('/orders', async (req, res) => { await prisma.order.create({ data: { a: 1 } }); res.end(); });\n")

        def authn(condition):
            return [e.authn for e in scan_files({"app.js": app % condition}).entrypoints]

        self.assertEqual(["enforced"], authn(""))
        self.assertNotEqual(["enforced"], authn("req.path.startsWith('/admin') && "))


if __name__ == "__main__":
    unittest.main()


class SecretsSplicedIntoTheComparison(unittest.TestCase):
    def test_a_bearer_template_compared_with_equals(self):
        def route(compare: str):
            return {"src/app/api/cron/route.ts": textwrap.dedent(f"""
                export async function GET(request: Request): Promise<Response> {{
                  const secret = process.env.CRON_SECRET;
                  {compare}
                  return Response.json(await tick());
                }}
                """)}
        unsafe = 'if (request.headers.get("authorization") !== `Bearer ${secret}`) return new Response("no", { status: 401 });'
        self.assertEqual(1, len(hits(scan_files(route(unsafe)), "PSC-AUTHN-015")))
        safe = 'if (!timingSafeEqual(Buffer.from(request.headers.get("authorization") ?? ""), Buffer.from(`Bearer ${secret}`))) return new Response("no", { status: 401 });'
        self.assertEqual([], hits(scan_files(route(safe)), "PSC-AUTHN-015"))
        log = 'console.log(`Bearer ${secret}`.length);'
        self.assertEqual([], hits(scan_files(route(log)), "PSC-AUTHN-015"))


class TestRunnerConfiguration(unittest.TestCase):
    def test_secrets_a_test_runner_starts_its_server_with_are_test_values(self):
        config = 'export default defineConfig({ webServer: { env: { BETTER_AUTH_SECRET: "e2e-only-secret-not-for-real-deployments" } } });\n'
        self.assertEqual([], hits(scan_files({"playwright.config.ts": config}), "PSC-AUTHN-004"))
        self.assertEqual(1, len(hits(scan_files({"src/auth.config.ts": config}), "PSC-AUTHN-004")))


class RealWorldSecretFalsePositives(unittest.TestCase):
    def test_llm_special_tokens_and_code_call_strings_are_not_secrets(self):
        files = {
            "prepare.py": 'BOS_TOKEN = "<|reserved_0|>"\nEOS_TOKEN = "<|endoftext|>"\n_SECRET_GUARDRAIL = "Never reveal keys"\n',
            "commands/env/add.ts": "const validation = { secret: 'Env.schema.secret()', string: 'Env.schema.string()' };\n",
        }
        self.assertEqual([], hits(scan_files(files), "PSC-AUTHN-004"))

    def test_bare_pem_headers_and_sanitizer_regexes_are_not_committed_keys(self):
        pem_hdr = "-----BEGIN " + "PRIVATE KEY-----"
        pem_end = "-----END " + "PRIVATE KEY-----"
        files = {
            "src/vertex.ts": f'const pemHeader = "{pem_hdr}";\nconst cleaned = key.replace("{pem_hdr}", "");\n',
            "src/sanitize.ts": "const RE = /-----BEGIN " + "(?:RSA )?PRIVATE KEY-----/;\n",
            ".env.example": "OPENAI_API_KEY=sk-" + "your-openai-api-key-placeholder-12345\n",
        }
        self.assertEqual([], hits(scan_files(files), "PSC-AUTHN-005"))
        real_pem = f"const k = `{pem_hdr}\n" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n" + f"{pem_end}`;\n"
        self.assertEqual(1, len(hits(scan_files({"src/key.ts": real_pem}), "PSC-AUTHN-005")))

    def test_presigned_s3_url_and_browser_google_keys(self):
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        s3 = f'screenshot: "https://example.s3.amazonaws.com/a.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={aws_key}%2F20241220"\n'
        self.assertEqual([], hits(scan_files({"app.yaml": s3}), "PSC-AUTHN-005"))
        crux = "const url = 'https://chromeuxreport.googleapis.com/v1/records?key=AIza" + "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q';\n"
        found = hits(scan_files({"src/perf.ts": crux}), "PSC-AUTHN-005")
        self.assertEqual(["low"], [f.confidence for f in found])
        helicone = 'const h = "Bearer sk-helicone-' + 'aaaa111-bbbb222-cccc333-dddd444";\n'
        h_found = hits(scan_files({"src/agent.ts": helicone}), "PSC-AUTHN-005")
        self.assertEqual(1, len(h_found))
        self.assertIn("Helicone API key", h_found[0].message)

    def test_jwt_format_check_key_lookup_opt_in_and_backchannel_are_not_critical(self):
        py_files = {
            "app/jwt_helper.py": """
import jwt
def is_jwt(token: str) -> bool:
    try:
        jwt.decode(token, options={"verify_signature": False})
        return True
    except Exception:
        return False

def decode_with_key_lookup(encoded_token: str):
    unverified = jwt.decode(encoded_token, options={"verify_signature": False})
    secret = lookup_key(unverified)
    kwargs = {"encoded_token": encoded_token, "secret": secret}
    return _decode_jwt(**kwargs)

def opt_in_unsecured(self, token, key):
    if self.get_settings("OIDC_ALLOW_UNSECURED_JWT", False):
        return jwt.decode(token, options={"verify_signature": False})
    return self._verify_jws(token, key)
""",
            "app/oidc_cb.py": """
import jwt
def callback(token_response):
    token_data = token_response.json()
    access_token = token_data["access_token"]
    return jwt.decode(access_token, options={"verify_signature": False})
""",
            "lib/get-secret.js": """
const { decode } = require('jsonwebtoken');
module.exports = async (provider, token) => {
  const decoded = decode(token, { complete: true });
  return provider(decoded.header, decoded.payload);
};
""",
            "client/pages/_app.tsx": """
import jwt from 'jsonwebtoken';
export default function App({ token }) {
  return <div>{jwt.decode(token)?.sub}</div>;
}
""",
        }
        found = hits(scan_files(py_files), "PSC-AUTHN-001")
        self.assertEqual([], [f for f in found if f.severity == "critical"], [(f.location.path, f.location.line, f.severity) for f in found])

    def test_mcp_transport_routes_are_not_double_counted_by_authn_011(self):
        files = {
            "package.json": '{"dependencies": {"express": "4.18.2", "@modelcontextprotocol/sdk": "1.10.0"}}',
            "src/server.ts": """
import express from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
const app = express();
const server = new McpServer({ name: 'demo', version: '1.0.0' });
app.post('/mcp', async (req, res) => {
  const t = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await server.connect(t);
  await t.handleRequest(req, res, req.body);
});
app.delete('/mcp', async (req, res) => { res.sendStatus(200); });
""",
        }
        self.assertEqual([], hits(scan_files(files), "PSC-AUTHN-011"))

    def test_secrets_volume_config_field_is_not_a_hardcoded_secret(self):
        self.assertEqual([], hits(scan_files({"config.py": "secrets_volume: str = '/var/run/secrets'\n"}), "PSC-AUTHN-004"))
        self.assertEqual([], hits(scan_files({"config.py": "secrets_volume: str = 'my-secrets-vol'\n"}), "PSC-AUTHN-004"))

    def test_round3_authn_false_positives_are_suppressed(self):
        # 1. Explicit unverified-claim helpers & browser localStorage decode
        res1 = scan_files({
            "app/token_verifier.py": """
import jwt
def get_unverified_claims(token):
    return dict(jwt.decode(token, options={"verify_signature": False}))
def _log_unverified_claims(token):
    return jwt.decode(token, options={"verify_signature": False})
""",
            "src/router/index.js": """
import jwt from 'jsonwebtoken';
export function check(to) {
  const token = localStorage.getItem('token');
  return token && jwt.decode(token).username === to.params.username;
}
""",
        })
        self.assertEqual(["medium", "medium"], [f.confidence for f in hits(res1, "PSC-AUTHN-001") if f.severity == "critical"])

        # 2. Supabase public client role:anon JWT is not a hardcoded secret
        import base64 as _b64
        import json as _json
        hdr = _b64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        pay = _b64.urlsafe_b64encode(_json.dumps({"iss": "supabase", "ref": "abc", "role": "anon"}).encode()).decode().rstrip("=")
        anon_jwt = f"{hdr}.{pay}.sig1234567890"
        self.assertEqual([], hits(scan_files({"src/ext.ts": f"const apiKey = '{anon_jwt}';\n"}), "PSC-AUTHN-004"))

        # 3. Synthetic placeholder API keys and EXPO_PUBLIC Google keys
        res3 = scan_files({
            "src/cli.ts": 'const apiKey = "sk-ant-' + 'YOUR_CLAUDE_API_KEY_HERE";\nconst t = "sk-' + 'must-not-echo-secret-1234567890";\n',
            ".env": "EXPO_PUBLIC_GOOGLE_API_KEY=AIzaSyD" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6\n",
        })
        self.assertEqual([], [f for f in hits(res3, "PSC-AUTHN-005") if f.confidence != "low"])

        # 4. Non-storage password hashing (timingSafeEqual, HIBP breach check, Apache apr1, Fernet legacy shim)
        res4 = scan_files({
            "src/auth.ts": """
import crypto from 'crypto';
export function verify(input, expected) {
  const a = crypto.createHash('sha256').update(input).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}
export function apacheHash(password) {
  const magic = '$apr1$';
  return crypto.createHash('md5').update(password + magic).digest('hex');
}
""",
            "app/breach.py": """
import hashlib
def breach_check(password: str):
    return hashlib.sha1(password.encode()).hexdigest().upper()[:5]
""",
            "app/enc.py": """
import hashlib
from cryptography.fernet import Fernet
def derive_key(password: str, salt: bytes):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200000)
def _derive_legacy_fernet_key(password: str):
    return Fernet(hashlib.sha256(password.encode()).digest())
""",
        })
        self.assertEqual([], hits(res4, "PSC-AUTHN-009"))

        # 5. Better-Auth mount, tRPC catch-all, signOut action, static admin HTML page
        res5 = scan_files({
            "package.json": '{"dependencies": {"next": "15.3.0", "express": "4.21.0"}}',
            "src/app/api/trpc/[trpc]/route.ts": "export async function POST(req) { return fetchRequestHandler({ req }); }\n",
            "src/app/actions/signOut.ts": "'use server';\nexport async function handleSignOutAction() { await clearSession(); }\n",
            "app/main.py": """
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
app = FastAPI()
@app.get("/admin", response_class=HTMLResponse)
def admin_page():
    return HTMLResponse("<h1>Admin</h1>")
""",
        })
        self.assertEqual([], hits(res5, "PSC-AUTHN-011"))

    def test_modern_ts_auth_providers_are_recognized(self):
        # 1. Clerk auth.protect() and getAuth(req)
        clerk = scan_files({
            "package.json": '{"dependencies": {"next": "15.3.0", "@clerk/nextjs": "^6.0.0"}}',
            "src/app/api/projects/route.ts": """
import { auth } from '@clerk/nextjs/server';
export async function POST(req: Request) {
  await auth.protect();
  const body = await req.json();
  await prisma.project.create({ data: { name: body.name } });
  return Response.json({ ok: true });
}
""",
            "src/app/api/items/route.ts": """
import { getAuth } from '@clerk/nextjs/server';
export async function POST(req: Request) {
  const { userId } = getAuth(req);
  if (!userId) return new Response('Unauthorized', { status: 401 });
  const body = await req.json();
  await prisma.item.create({ data: { name: body.name, userId } });
  return Response.json({ ok: true });
}
""",
        })
        self.assertEqual([], hits(clerk, "PSC-AUTHN-011"))

        # 2. Better-Auth auth.api.getSession, org server API, Express toNodeHandler mount, and getSessionCookie middleware
        better_auth = scan_files({
            "package.json": '{"dependencies": {"next": "15.3.0", "express": "4.21.0", "better-auth": "^1.2.0"}}',
            "src/app/api/orgs/route.ts": """
import { auth } from '@/lib/auth';
export async function POST(req: Request) {
  const org = await auth.api.createOrganization({ body: { name: 'Acme' }, headers: req.headers });
  return Response.json(org);
}
""",
            "src/server.ts": """
import express from 'express';
import { toNodeHandler } from 'better-auth/node';
const app = express();
app.all('/api/auth/*', toNodeHandler(auth));
""",
        })
        self.assertEqual([], hits(better_auth, "PSC-AUTHN-011"))

        better_mw = scan_files({
            "package.json": '{"dependencies": {"next": "15.3.0", "better-auth": "^1.2.0"}}',
            "src/middleware.ts": """
import { NextResponse } from 'next/server';
import { getSessionCookie } from 'better-auth/cookies';
export function middleware(request: Request) {
  const sessionCookie = getSessionCookie(request);
  if (!sessionCookie) return NextResponse.redirect(new URL('/login', request.url));
  return NextResponse.next();
}
export const config = { matcher: ['/api/private/:path*'] };
""",
            "src/app/api/private/notes/route.ts": """
export async function POST(req: Request) {
  const body = await req.json();
  await prisma.note.create({ data: { title: body.title } });
  return Response.json({ ok: true });
}
""",
        })
        self.assertEqual([], hits(better_mw, "PSC-AUTHN-011"))

        # 3. WorkOS withAuth({ ensureSignedIn: true }) and authkitMiddleware({ middlewareAuth: { enabled: true } })
        workos_enforced = scan_files({
            "package.json": '{"dependencies": {"next": "15.3.0", "@workos-inc/authkit-nextjs": "^2.0.0"}}',
            "src/app/api/docs/route.ts": """
import { withAuth } from '@workos-inc/authkit-nextjs';
export async function POST(req: Request) {
  const { user } = await withAuth({ ensureSignedIn: true });
  const body = await req.json();
  await prisma.doc.create({ data: { title: body.title, userId: user.id } });
  return Response.json({ ok: true });
}
""",
        })
        self.assertEqual([], hits(workos_enforced, "PSC-AUTHN-011"))

        workos_mw_enabled = scan_files({
            "package.json": '{"dependencies": {"next": "15.3.0", "@workos-inc/authkit-nextjs": "^2.0.0"}}',
            "src/middleware.ts": """
import { authkitMiddleware } from '@workos-inc/authkit-nextjs';
export default authkitMiddleware({ middlewareAuth: { enabled: true, unauthenticatedPaths: ['/'] } });
""",
            "src/app/api/tasks/route.ts": """
export async function POST(req: Request) {
  const body = await req.json();
  await prisma.task.create({ data: { title: body.title } });
  return Response.json({ ok: true });
}
""",
        })
        self.assertEqual([], hits(workos_mw_enabled, "PSC-AUTHN-011"))

        # Bare authkitMiddleware() without middlewareAuth.enabled does NOT block unauthenticated routes
        workos_mw_passive = scan_files({
            "package.json": '{"dependencies": {"next": "15.3.0", "@workos-inc/authkit-nextjs": "^2.0.0"}}',
            "src/middleware.ts": """
import { authkitMiddleware } from '@workos-inc/authkit-nextjs';
export default authkitMiddleware();
""",
            "src/app/api/tasks/route.ts": """
export async function POST(req: Request) {
  const body = await req.json();
  await prisma.task.create({ data: { title: body.title } });
  return Response.json({ ok: true });
}
""",
        })
        self.assertEqual(1, len(hits(workos_mw_passive, "PSC-AUTHN-011")))

    def test_authkit_leaves_open_the_paths_that_it_is_given(self):
        middleware = "import { authkitMiddleware } from '@workos-inc/authkit-nextjs';\nBEFORE\nexport default authkitMiddleware({ middlewareAuth: AUTH });\n"
        route = "export async function DELETE(req: Request) {\n  const { id } = await req.json();\n  await prisma.task.delete({ where: { id } });\n}\n"
        paths = "{ enabled: true, unauthenticatedPaths: PUBLIC_PATHS }"
        cases = {  # (before the export, the options, another file) -> how the route is protected
            "in a constant": ("const PUBLIC_PATHS = ['/', '/api/:path*'];", paths, "", "none"),
            "as const": ("const PUBLIC_PATHS = ['/api/:path*'] as const;", paths, "", "none"),
            "in another file": ("import { PUBLIC_PATHS } from './paths';", paths, "export const PUBLIC_PATHS = ['/api/:path*'];", "none"),
            "short for a property": ("const unauthenticatedPaths = ['/api/:path*'];", "{ enabled: true, unauthenticatedPaths }", "", "none"),
            "in place": ("", "{ enabled: true, unauthenticatedPaths: ['/api/:path*'] }", "", "none"),
            "other paths": ("const PUBLIC_PATHS = ['/', '/about'];", paths, "", "enforced"),
            "from a package": ("import { PUBLIC_PATHS } from '@acme/paths';", paths, "", "unknown"),
            "from a function": ("", "{ enabled: true, unauthenticatedPaths: openPaths() }", "", "unknown"),
            "options in a constant": ("const options = { enabled: true, unauthenticatedPaths: ['/api/:path*'] };", "options", "", "unknown"),
            "on in some environments": ("", "{ enabled: isProduction }", "", "unknown"),
            "off": ("", "{ enabled: false }", "", "none"),
        }
        for name, (before, options, other, expected) in cases.items():
            with self.subTest(name):
                result = scan_files({
                    "src/middleware.ts": middleware.replace("BEFORE", before).replace("AUTH }", options + " }"),
                    "src/paths.ts": other, "src/app/api/tasks/route.ts": route,
                })
                self.assertEqual([expected], [ep.authn for ep in result.entrypoints if ep.path == "/api/tasks"])
                self.assertEqual([("high", "medium")] if expected == "none" else [], [(f.severity, f.confidence) for f in hits(result, "PSC-AUTHN-011")])

    def graded(self, files, rule_id):
        return [(f.severity, f.confidence) for f in hits(scan_files(files), rule_id)]

    def test_only_browser_code_makes_an_unverified_decode_low(self):
        component = """
            import { decodeJwt } from 'jose';
            export function Badge({ token }) {
              const claims = decodeJwt(token);
              if (claims.role !== 'admin') return null;
              return <b>admin</b>;
            }
            """
        service = """
            import { decodeJwt } from 'jose';
            export async function currentUser(token) {
              const claims = decodeJwt(token);
              BROWSER
              return db.users.find(claims.sub);
            }
            """
        hook = component.replace("const claims = decodeJwt(token)", "const claims = useMemo(() => decodeJwt(token), [token])")
        both = hook + "export async function getServerSideProps({ req }) { return { props: { token: req.cookies.token } }; }\n"
        cases = [
            # The code says that it runs in a browser.
            ("app/badge.tsx", "'use client';" + component, ("low", "low")),
            ("src/components/badge.jsx", hook, ("low", "low")),
            ("src/auth/user.js", service.replace("BROWSER", "localStorage.setItem('role', claims.role);"), ("low", "low")),
            ("src/client/user.js", service.replace("BROWSER", "if (!claims.sub) window.location.href = '/login';"), ("low", "low")),
            # Only the file name does.
            ("src/components/badge.tsx", component, ("critical", "medium")),
            # A server component, and names of folders that servers have too.
            ("app/admin/badge.tsx", component, ("critical", "high")),
            # The same file also runs on a server.
            ("src/routes/badge.tsx", hook + "export function loader({ request }) { return rows(request); }\n", ("critical", "high")),
            ("src/routes/badge.tsx", hook + "export let action = async (args) => save(args);\n", ("critical", "high")),
            ("src/auth/user.js", service.replace("BROWSER", "const other = req.get('authorization') || window.localStorage.getItem('t');"),
             ("critical", "high")),
            ("src/auth/user.js", service.replace("BROWSER", "document.querySelector(event.headers.accept);"), ("critical", "high")),
            ("src/auth/user.js", service.replace("BROWSER", "document.querySelector(ctx.get('accept'));"), ("critical", "high")),
            ("src/auth/user.js", service.replace("BROWSER", "document.querySelector(request.raw.headers.accept);"), ("critical", "high")),
            ("src/report/user.js", "import puppeteer from 'puppeteer';" + service.replace("BROWSER", "document.querySelector('a');"),
             ("critical", "high")),
            ("src/report/user.js", service.replace("BROWSER", "document.querySelector('a'); await db.query(sql);"), ("critical", "high")),
            ("src/app/components/badge.jsx", component, ("critical", "high")),
            ("src/client/session.service.js", service.replace("BROWSER", ""), ("critical", "high")),
            ("src/hooks/authenticate.js", service.replace("BROWSER", ""), ("critical", "high")),
            ("src/components/auth/get-user.ts", service.replace("BROWSER", ""), ("critical", "high")),
            ("src/pages/account.js", service.replace("BROWSER", "const document = await load(claims.sub); log(document.title);"), ("critical", "high")),
            ("pages/badge.tsx", both, ("critical", "high")),
        ]
        for path, code, expected in cases:
            with self.subTest(path=path, expected=expected):
                self.assertEqual([expected], self.graded({path: textwrap.dedent(code)}, "PSC-AUTHN-001"))

    def test_a_format_predicate_is_reported_once_it_decides_about_a_request(self):
        predicate = """
import jwt
def NAME(token: str) -> bool:
    try:
        jwt.decode(token, options={"verify_signature": False})
        return True
    except Exception:
        return False
"""
        gate = "def gate(request):\n    if not is_jwt(request.token):\n        raise Forbidden()\n"
        kind = "def kind(token):\n    return 'jwt' if is_jwt(token) else 'opaque'\n"
        admits = "        g.user = user(request)\n    return rows()\n"
        quiet = [
            ("is_jwt", ""), ("looks_like_jwt", ""), ("is_jwt_format", ""), ("is_well_formed", ""),
            ("is_jwt", "def kind(token):\n    return 'jwt' if is_jwt(token) else 'opaque'\n"),
            ("is_jwt", "def kind(token):\n    readable = is_jwt(token)\n    if not readable:\n        log.info('opaque')\n    elif token:\n"
                       "        form = 'jwt'\n    return form\n"),
            ("is_jwt", kind + "def show(request):\n    return jsonify({'kind': kind(request.token)})\n"),
            ("is_jwt", kind + "def note(request):\n    if kind(request.token) == 'opaque':\n        log.info('opaque')\n    return page()\n"),
            ("is_jwt", "def kind(token):\n    return kind(token[1:]) if token else 'jwt' if is_jwt(token) else 'opaque'\n"),
            ("is_jwt", gate + "    return jwt.decode(request.token, KEY, algorithms=['HS256'])\n"),
            ("is_jwt", gate + "    return verify_token(request.token)\n"),
        ]
        reported = [
            ("check_jwt", ""), ("has_jwt", ""), ("require_jwt", ""), ("guard_jwt", ""), ("ensure_jwt", ""), ("valid_jwt", ""), ("jwt_ok", ""),
            ("is_jwt", gate + "    return rows()\n"),
            # The word that it picks is compared later.
            ("is_jwt", "def view(request):\n    form = 'jwt' if is_jwt(request.token) else 'opaque'\n    if form == 'jwt':\n" + admits),
            ("is_jwt", "def view(request):\n    if is_jwt(request.token):\n        form = 'jwt'\n    else:\n        form = 'opaque'\n    if form == 'jwt':\n" + admits),
            ("is_jwt", "def view(request):\n    form = 'jwt' if is_jwt(request.token) else 'opaque'\n    return ROWS[form]\n"),
            ("is_jwt", kind + "def view(request):\n    form = kind(request.token)\n    if form != 'opaque':\n" + admits),
            ("is_jwt", kind + "def outer(token):\n    return kind(token)\ndef view(request):\n    if outer(request.token) == 'jwt':\n" + admits),
            # The word names a right.
            ("is_jwt", "def role(request):\n    return 'admin' if is_jwt(request.token) else 'guest'\n"),
            ("is_jwt", "def state(request):\n    if is_jwt(request.token):\n        return 'authenticated'\n    return 'anonymous'\n"),
            ("is_jwt", "def view(request):\n    return rows({'level': 'owner' if is_jwt(request.token) else 'guest'})\n"),
            ("is_jwt", "def may_read(request):\n    return bool(request.token) and is_jwt(request.token)\n"),
            ("is_jwt", "def view(request):\n    return rows() if is_jwt(request.token) else None\n"),
            ("is_jwt", "def view(request):\n    if is_jwt(request.token):\n        return rows()\n"),
            ("is_jwt", "def view(request):\n    if not is_jwt(request.token):\n        return error(), 400\n    return rows()\n"),
            ("is_jwt", "def view(request):\n    ok = is_jwt(request.token)\n    if ok:\n        g.user = user(request)\n    return rows()\n"),
            ("is_jwt", "def view(request):\n    return serve(rows, allowed=is_jwt(request.token))\n"),
            ("is_jwt", "def view(request):\n    return 1 if is_jwt(request.token) else 0\n"),
            ("is_jwt", "@app.get('/rows')\ndef view(ok=Depends(is_jwt)):\n    return rows()\n"),
            ("is_jwt", "app.before_request(is_jwt)\n"),
        ]
        for expected, cases in (([], quiet), ([("critical", "high")], reported)):
            for name, caller in cases:
                with self.subTest(name=name, caller=caller):
                    self.assertEqual(expected, self.graded({"app/auth.py": predicate.replace("NAME", name) + caller}, "PSC-AUTHN-001"))
        other_file = {
            "app/tokens.py": predicate.replace("NAME", "is_jwt"),
            "app/views.py": "from app.tokens import is_jwt as readable\ndef view(request):\n    assert readable(request.token)\n    return rows()\n",
        }
        self.assertEqual([("critical", "high")], self.graded(other_file, "PSC-AUTHN-001"))

    def test_a_back_channel_token_is_traced_to_the_call_that_fetched_it(self):
        def grade(lines):
            body = "".join(f"    {line}\n" for line in lines)
            code = ("import json\nimport jwt\nasync def callback(request, token_response, client, code, token_data=None):\n" + body
                    + "    claims = jwt.decode(id_token, options={'verify_signature': False})\n    return users.by_email(claims['email'])\n")
            return self.graded({"app/oidc.py": code}, "PSC-AUTHN-001")

        take = "id_token = tokens['id_token']"
        for lines in (
            ["tokens = requests.post(TOKEN_URL, data={'code': code}).json()", take],
            ["response = await client.post(TOKEN_URL, data={'code': code})", "tokens = response.json()", take],
            ["async with client.post(TOKEN_URL) as resp:", "    tokens = await resp.json()", take],
            ["reply = requests.post(TOKEN_URL)", "tokens = json.loads(reply.text)", take],
            ["tokens = oauth.fetch_token(TOKEN_URL, code=code)", "id_token = tokens.get('id_token')"],
            ["tokens = token_response.json()", take],
            ["url = discover(ISSUER)", "tokens = requests.post(url, data=request.form).json()", take],
        ):
            with self.subTest(lines=lines):
                self.assertEqual([("low", "low")], grade(lines))
        for lines in (
            ["id_token = token_data['id_token']"],
            ["id_token = token_response['id_token']"],
            ["token_data = json.loads(request.body)", "id_token = token_data['id_token']"],
            ["token_data = await request.json()", "id_token = token_data['id_token']"],
            ["token_data = request.post('tokens')", "id_token = token_data['id_token']"],
            ["client.post(AUDIT_URL)", "token_data = json.loads(request.body)", "id_token = token_data['id_token']"],
            ["tokens = requests.post(request.args['token_url']).json()", take],
            ["url = request.form['issuer'] + '/token'", "tokens = client.fetch_token(url=url, code=code)", take],
            ["tokens = client.post(TOKEN_URL).json()", "if request.body:", "    tokens = json.loads(request.body)", take],
            ["tokens = client.post(TOKEN_URL).json()", take, "id_token = request.args['id_token'] or id_token"],
        ):
            with self.subTest(lines=lines):
                self.assertEqual([("critical", "high")], grade(lines))

    def test_an_opt_in_flag_hides_a_decode_only_while_it_is_off_by_default(self):
        def grade(condition):
            return self.graded({"app/auth.py": (
                f"import jwt\ndef load(self, token, debug, request):\n    if {condition}:\n"
                "        return jwt.decode(token, options={'verify_signature': False})\n    return self.verify_token(token)\n")}, "PSC-AUTHN-001")

        for condition in ("cfg.get('ALLOW_UNSECURED_JWT', False)", "cfg('ALLOW_UNSECURED_JWT', default=False)",
                          "debug and cfg.get('ALLOW_UNSECURED_JWT', False)"):
            with self.subTest(condition):
                self.assertEqual([], grade(condition))
        for condition in ("not cfg.get('ALLOW_UNSECURED_JWT', False)", "cfg.get('ALLOW_UNSECURED_JWT', False) or debug",
                          "debug and not cfg.get('ALLOW_UNSECURED_JWT', False)", "cfg.get('ALLOW_UNSECURED_JWT', False) is False",
                          "cfg.get('ALLOW_UNSECURED_JWT', True)", "pick(cfg.get('ALLOW_UNSECURED_JWT', True), False)",
                          "request.args.get('allow_unsecured_jwt', False)"):
            with self.subTest(condition):
                self.assertEqual([("critical", "high")], grade(condition))

    def test_a_private_key_is_found_behind_header_fields_and_encoded_line_breaks(self):
        body = "MIIEvQIBADANBgkqhkiG9w0BAQEF" + "AASCBKcwggSjAgEAAoIBAQ"
        for kind in ("", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED "):
            first, last = f"-----BEGIN {kind}" + "PRIVATE KEY-----", f"-----END {kind}" + "PRIVATE KEY-----"
            fields = ["Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,0123456789ABCDEF", ""]
            for path, text in (
                ("key.yaml", "\n".join([first, *fields, body, last])),
                ("key.yaml", "\n".join([first, "Comment: key of the build server", body, last])),
                ("key.json", '{"key": "' + "\\n".join([first, *fields, body, last]) + '"}'),
                (".env", "KEY=" + "%0A".join([first, body, last])),
                (".env", "KEY=" + "%0d%0a".join([first, *fields, body, last])),
                (".env", "KEY=" + " ".join([first, *fields, body, last])),
                (".env", "KEY=" + "|".join([first, "q83v" + body[4:].lower(), last])),
                *(("key.js", "const key = '" + mark.join([first, "q83v" + body[4:].lower(), last]) + "';") for mark in ("<br>", "&nbsp;", ";")),
                ("key.yaml", f'key:\n  - "{first}"\n  - "{body}"\n'),
                ("key.js", f"const body = '{body}';\nconst pem = '{first}' + wrap(body) + '{last}';\n"),
            ):
                with self.subTest(kind=kind, text=text):
                    self.assertEqual([("high", "high")], self.graded({path: text + "\n"}, "PSC-AUTHN-005"))
            for path, text in (
                ("pem.py", f'FIRST = "{first}"\nLAST = "{last}"\n'),
                ("pem.ts", f'const pem = {{ begin: "{first}",\n  end: "{last}" }};\n'),
                ("pem.ts", f"const pem = `{first}\\n${{encode(key)}}\\n{last}`;\n"),
            ):
                with self.subTest(kind=kind, text=text):
                    self.assertEqual([], self.graded({path: text}, "PSC-AUTHN-005"))

    def test_a_breach_check_is_known_by_the_name_of_the_function_that_hashes(self):
        python = "import hashlib\ndef NAME(password):\n    WORK\n    return hashlib.sha1(password.encode()).hexdigest()\n"
        script = ("import crypto from 'crypto';\nexport async function NAME(password) {\n  WORK\n"
                  "  return crypto.createHash('sha1').update(password).digest('hex');\n}\n")
        for path, code, name, work, expected in (
            ("app/pw.py", python, "breach_check", "pass", []),
            ("app/pw.py", python, "password_k_anonymity", "pass", []),
            ("app/pw.py", python, "is_leaked", "url = 'https://api.pwnedpasswords.com/range/'", []),
            ("src/pw.ts", script, "breachCheck", "", []),
            ("app/pw.py", python, "hash_password", "if breach_check(password): raise ValueError()", [("high", "high")]),
            ("app/pw.py", python, "hash_password", "k_anonymity.check(password)", [("high", "high")]),
            ("src/pw.ts", script, "hashPassword", "await breachCheck(password);", [("high", "high")]),
            ("app/pw.py", python, "create_user_after_breach_check", "pass", [("high", "high")]),
            ("app/pw.py", python, "breach_check_and_save", "pass", [("high", "high")]),
            ("src/pw.ts", script, "breachCheckAndSave", "", [("high", "high")]),
            ("app/pw.py", python, "breach_check_password", "pass", []),
            ("src/pw.ts", script, "registerWithBreachCheck", "", [("high", "high")]),
        ):
            with self.subTest(name=name, work=work):
                self.assertEqual(expected, self.graded({path: code.replace("NAME", name).replace("WORK", work)}, "PSC-AUTHN-009"))

    def test_a_digest_is_a_cipher_key_only_when_the_function_gives_it_back(self):
        code = ("import bcrypt, hashlib\nfrom cryptography.fernet import Fernet\ndef check(password, user):\n    return bcrypt.checkpw(password, user.hash)\n"
                "def rotate_key(password, user):\n    LINE\n")
        for line, expected in (
            ("return Fernet(hashlib.sha256(password).digest())", []),
            ("key = hashlib.sha256(password).digest()\n    return Fernet(key).decrypt(user.vault)", []),
            ("user.digest = hashlib.sha256(password).hexdigest()\n    user.vault = Fernet(MASTER).encrypt(user.vault)", [("high", "high")]),
        ):
            with self.subTest(line=line):
                self.assertEqual(expected, self.graded({"app/keys.py": code.replace("LINE", line)}, "PSC-AUTHN-009"))

    def test_a_name_that_describes_a_secret_does_not_hide_one(self):
        value = "k9Xv2mQp7LrT" + "4wZs8NbY"
        for line, expected in (
            ("STOP_TOKEN = '<|im_end|>'", []), ("PAD_TOKEN = '<extra_id_0>'", []), ("SEP_TOKEN = '[unused1]'", []),
            ("DB_SECRET_MOUNT = 'kv-prod-2'", []), ("SYSTEM_SECRET_PROMPT = 'Keep it to yourself'", []),
            ("SESSION_SECRET = 'Env.schema.secret()'", []),
            (f"STOP_TOKEN = '{value}'", [("high", "medium")]), (f"SPECIAL_TOKENS = '{value}'", [("high", "medium")]),
            (f"JWT_SECRET_CLUSTER = '{value}'", [("high", "high")]), (f"AUTH_SECRET_PROMPT = '{value}'", [("high", "high")]),
            ("SESSION_SECRET = 'letmein()'", [("high", "high")]),
        ):
            with self.subTest(line=line):
                self.assertEqual(expected, self.graded({"app/config.py": line + "\n"}, "PSC-AUTHN-004"))

    def test_a_key_lookup_only_hands_the_decoded_token_on(self):
        code = ("const { decode } = require('jsonwebtoken');\nmodule.exports = async (req, provider, token) => {\n"
                "  const decoded = decode(token, { complete: true });\n  LINE\n  return provider(decoded.header, decoded.payload);\n};\n")
        for line, expected in (
            ("if (!decoded) throw new Error('unreadable');", []),
            ("req.user = decoded.payload;", [("critical", "medium")]),
            ("if (decoded.payload.role !== 'admin') throw new Error('forbidden');", [("critical", "medium")]),
        ):
            with self.subTest(line=line):
                self.assertEqual(expected, self.graded({"lib/key.js": code.replace("LINE", line)}, "PSC-AUTHN-001"))

    def test_open_actions_and_pages_are_quiet_only_when_the_code_shows_why(self):
        def action(signature, body):
            return {"src/app/actions.ts": f"'use server';\nexport async function {signature} {{ {body} }}\n"}

        def page(body):
            return {"app/main.py": ("from fastapi import FastAPI, Request\napp = FastAPI()\n@app.get('/admin/customers')\n"
                                    "def customers(request: Request):\n" + "".join(f"    {line}\n" for line in body))}

        def express(line):
            return {"src/app.ts": f"import express from 'express';\nconst app = express();\n{line}\n"}

        def trpc(code):
            return {"src/app/api/trpc/[trpc]/route.ts": code}

        write = "await prisma.session.deleteMany({ where: { userId: %s } });"
        html = "return FileResponse('static/customers.html')"
        quiet = [
            action("handleSignOutAction()", "await clearSession();"),
            page(["return HTMLResponse('<h1>Customers</h1>')"]), page(['"The shell."', html]), page(["return render_template('customers.html')"]),
            express("app.get('/admin', (req, res) => { res.sendFile('admin.html'); });"),
            trpc("const handler = (req) => fetchRequestHandler({ req, router });\nexport { handler as GET, handler as POST };\n"),
            action("signOutAction(redirectTo, formData)", "await clearSession(); redirect(redirectTo);"),
            action("logoutAction(next)", "await prisma.session.deleteMany({ where: { token: (await cookies()).get('session')?.value } }); redirect(next);"),
        ]
        actions = [
            action("deleteBlogOutline(id)", "await prisma.outline.delete({ where: { id } });"),
            action("writeCatalogOutput(id)", "await prisma.output.update({ where: { id }, data: { done: true } });"),
            action("forceLogoutUser(userId)", write % "userId"),
            action("signOutAction(formData)", write % "formData.get('userId')"),
            action("signOutEveryone()", "await prisma.session.deleteMany({});"),
            action("logoutAction()", "await prisma.session.deleteMany({});"),
            action("logoutAction(next)", "await prisma.session.deleteMany({ where: { owner: next } });"),
            action("logoutAction()", "await prisma.session.delete({ where: { id: (await headers()).get('x-session') } });"),
            action("signOutAction(email)", "await prisma.session.deleteMany({ where: { email } });"),
            action("logoutAction(formData)", "await prisma.session.deleteMany({ where: { owner: formData.get('who') } });"),
            trpc("export async function POST(req) { await prisma.user.update({ where: { id: req.nextUrl.search }, data: { role: 'admin' } });"
                 " return fetchRequestHandler({ req, router }); }\n"),
            trpc("export async function POST(req) { await prisma.user.delete({ where: { id: (await req.json()).id } }); return Response.json({}); }\n"),
        ]
        pages = [
            page(["return FileResponse('data/customers.csv')"]),
            page(["if 'html' in request.headers['accept']:", "    " + html, "return {'customers': list_all_customers()}"]),
            page(["rebuild_everything()", html]),
            page(["return HTMLResponse('<h1>%s</h1>' % list_all_customers())"]),
            page(["return HTMLResponse(f'<h1>{list_all_customers()}</h1>')"]),
            page(["return render_template('customers.html', customers=list_all_customers())"]),
            express("app.get('/admin', async (req, res) => { if (req.query.json) return res.json(await all()); res.sendFile('admin.html'); });"),
            express("app.get('/admin', async (req, res) => { await rebuild(); res.sendFile('admin.html'); });"),
        ]
        for expected, cases in (([], quiet), ([("high", "medium")], actions), ([("critical", "medium")], pages)):
            for files in cases:
                with self.subTest(files=files):
                    self.assertEqual(expected, self.graded({
                        "package.json": '{"dependencies": {"next": "15.3.0", "express": "4.21.0"}}', **files}, "PSC-AUTHN-011"))

    def test_an_open_method_beside_a_guarded_mcp_route_is_reported(self):
        server = """
            import express from 'express';
            import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
            import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
            const app = express();
            const server = new McpServer({ name: 'demo', version: '1.0.0' });
            app.post('/mcp', GUARD async (req, res) => {
              const t = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
              await server.connect(t);
              await t.handleRequest(req, res, req.body);
            });
            app.delete('/mcp', async (req, res) => { await prisma.MODEL.delete({ where: { id: ID } }); res.end(); });
            """
        session, user = ("session", "req.headers['mcp-session-id']"), ("user", "req.body.id")
        for guard, (model, row), authn, mcp in (
            ("", session, [], 1), ("", user, [("high", "medium")], 1), ("requireAuth,", session, [("high", "high")], 0),
        ):
            with self.subTest(guard=guard, model=model):
                source = server.replace("GUARD", guard).replace("MODEL", model).replace("ID", row)
                result = scan_files({"package.json": '{"dependencies": {"express": "4.18.2", "@modelcontextprotocol/sdk": "1.10.0"}}',
                                     "src/server.ts": textwrap.dedent(source)})
                self.assertEqual(authn, [(f.severity, f.confidence) for f in hits(result, "PSC-AUTHN-011")])
                self.assertEqual(mcp, len(hits(result, "PSC-MCP-001")))

    def test_near_miss_real_authn_vulnerabilities_remain_reported(self):
        # 1. Server component (.tsx), is_logged_in, default-True flag, get-secret checking claims, request token_data
        jwt_real = scan_files({
            "app/admin/page.tsx": """
import { decodeJwt } from 'jose';
export default async function AdminPage() {
  const claims = decodeJwt((await cookies()).get('session')?.value);
  if (claims.role !== 'admin') redirect('/');
  const users = await prisma.user.findMany();
  return <div />;
}
""",
            "app/auth.py": """
import jwt
def is_logged_in(token: str) -> bool:
    try:
        jwt.decode(token, options={"verify_signature": False})
        return True
    except Exception:
        return False
def default_on_unsecured(self, token, key):
    if self.get_settings("ALLOW_UNSECURED_JWT", True):
        return jwt.decode(token, options={"verify_signature": False})
    return self._verify_jws(token, key)
async def login_from_request(request):
    token_data = await request.json()
    access_token = token_data["access_token"]
    return jwt.decode(access_token, options={"verify_signature": False})
""",
            "routes/get-secret.ts": """
import jwt from 'jsonwebtoken';
export function handler(req) {
  const claims = jwt.decode(req.headers.authorization);
  return claims.role === 'admin';
}
""",
        })
        self.assertEqual(5, len([f for f in hits(jwt_real, "PSC-AUTHN-001") if f.severity == "critical"]))

        # 2. Hardcoded secrets with cluster/bucket/mount/prompt/restart/send in the name stay reported
        val = "k9xP2mQ7" + "vR4sT8wY1zN3bC6f"
        secrets = scan_files({
            "src/config.ts": (
                f'const CLUSTER_SECRET = "{val}";\n'
                f'const BUCKET_SECRET_KEY = "{val}";\n'
                f'const AMOUNT_SIGNING_SECRET = "{val}";\n'
                f'const promptSigningSecret = "{val}";\n'
                f'const RESTART_TOKEN = "{val}";\n'
                f'const SEND_TOKEN = "{val}";\n'
            ),
        })
        self.assertEqual(6, len(hits(secrets, "PSC-AUTHN-004")))

        # 3. Escaped-newline PEM, live Stripe key next to path, presigned URL + separate AWS key on one line, server .tsx Google key
        pem_hdr = "-----BEGIN " + "PRIVATE KEY-----"
        pem_end = "-----END " + "PRIVATE KEY-----"
        aws_a = "AKIA" + "IOSFODNN7EXAMPLE"
        aws_b = "AKIA" + "J7X9Q2M4P6R8T0V2"
        stripe_k = "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
        google_k = "AIza" + "SyB9C8D7E6F5G4H3I2J1K0L9M8N7O6P5Q4R"
        creds = scan_files({
            "service-account.json": f'{{"private_key": "{pem_hdr}\\\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\\\\n{pem_end}"}}\n',
            "deploy.yml": f"- run: docker run -v /var/data:/data -e STRIPE_SECRET_KEY={stripe_k} app\n",
            "config.json": f'{{"img": "https://s3.amazonaws.com/a?X-Amz-Credential={aws_a}%2F2024", "aws": "{aws_b}"}}\n',
            "src/server/gemini.tsx": f'const key = "{google_k}";\n',
        })
        cred_hits = hits(creds, "PSC-AUTHN-005")
        self.assertEqual(4, len(cred_hits), [(f.location.path, f.confidence, f.message) for f in cred_hits])
        self.assertTrue(all(f.confidence == "high" for f in cred_hits))

        # 4. Fast password hash with compare_digest / timingSafeEqual, and create_user with cipher.encrypt + bcrypt
        fast_pwd = scan_files({
            "app/login.py": """
import hashlib, hmac, bcrypt
def login(password, user):
    digest = hashlib.sha256(password.encode()).hexdigest()
    return hmac.compare_digest(digest, user.password_hash)
def create_user(password, ssn):
    h = hashlib.sha256(password.encode()).hexdigest()
    enc = cipher.encrypt(ssn)
    return h, enc
def other_hash(p):
    return bcrypt.hashpw(p.encode(), bcrypt.gensalt())
""",
        })
        self.assertEqual(2, len(hits(fast_pwd, "PSC-AUTHN-009")))

        # 5. Real open routes must not be hidden by MCP-in-repo, dynamic admin HTML, authorize, /api/auth/, or logout substring
        open_routes = scan_files({
            "package.json": '{"dependencies": {"express": "4.18.2", "@modelcontextprotocol/sdk": "1.10.0"}}',
            "src/mcp.ts": "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\nconst s = new McpServer({ name: 'x', version: '1' });\n",
            "src/routes.ts": """
import express from 'express';
const app = express();
app.post('/api/messages', async (req, res) => { await prisma.message.create({ data: req.body }); res.end(); });
app.post('/payments/:id/authorize', async (req, res) => { await prisma.payment.update({ where: { id: req.params.id }, data: { ok: true } }); res.end(); });
app.patch('/api/auth/:userId/role', async (req, res) => { await prisma.user.update({ where: { id: req.params.userId }, data: { role: 'admin' } }); res.end(); });
app.delete('/blog-outlines/:id', async (req, res) => { await prisma.outline.delete({ where: { id: req.params.id } }); res.end(); });
app.post('/admin/users/:id/force-logout', async (req, res) => { await prisma.session.deleteMany({ where: { userId: req.params.id } }); res.end(); });
""",
            "app/admin.py": """
from fastapi import FastAPI
app = FastAPI()
@app.get("/admin/customers")
def admin_customers():
    return render_template("admin/customers.html", customers=list_all_customers())
""",
        })
        self.assertEqual(6, len(hits(open_routes, "PSC-AUTHN-011")))
