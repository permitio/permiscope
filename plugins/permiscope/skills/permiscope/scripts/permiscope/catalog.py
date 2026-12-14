"""Known auth-relevant libraries and a small, verified advisory list.

The advisory list is intentionally short and offline. It is not a substitute
for a dependency scanner (npm audit, pip-audit, Dependabot, OSV); it covers
auth-critical packages whose vulnerabilities change how Permiscope interprets code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

_L = Dict[Tuple[str, str], Tuple[str, str]]


def _entries(ecosystem: str, category: str, items: Dict[str, str]) -> _L:
    return {(ecosystem, name): (category, label) for name, label in items.items()}


LIBRARIES: _L = {}
for _eco, _cat, _items in [
    (
        "npm",
        "web-framework",
        {
            "express": "Express",
            "koa": "Koa",
            "hono": "Hono",
            "fastify": "Fastify",
            "@nestjs/core": "NestJS",
            "next": "Next.js",
            "@trpc/server": "tRPC",
            "@remix-run/node": "Remix",
            "@sveltejs/kit": "SvelteKit",
            "nuxt": "Nuxt",
            "@hapi/hapi": "hapi",
            "@apollo/server": "Apollo Server",
            "graphql-yoga": "GraphQL Yoga",
        },
    ),
    (
        "npm",
        "authn",
        {
            "passport": "Passport",
            "next-auth": "Auth.js (NextAuth)",
            "@auth/core": "Auth.js",
            "@clerk/nextjs": "Clerk",
            "@clerk/express": "Clerk",
            "@clerk/clerk-sdk-node": "Clerk",
            "@clerk/backend": "Clerk",
            "@auth0/nextjs-auth0": "Auth0",
            "express-openid-connect": "Auth0",
            "@supabase/supabase-js": "Supabase",
            "@supabase/ssr": "Supabase",
            "firebase-admin": "Firebase Admin",
            "better-auth": "Better Auth",
            "lucia": "Lucia",
            "@workos-inc/node": "WorkOS",
            "@workos-inc/authkit-nextjs": "WorkOS AuthKit",
            "@kinde-oss/kinde-auth-nextjs": "Kinde",
            "stytch": "Stytch",
            "@descope/node-sdk": "Descope",
            "@okta/jwt-verifier": "Okta",
            "@aws-amplify/auth": "Amazon Cognito",
            "aws-jwt-verify": "Amazon Cognito",
            "passport-local": "Passport (local)",
            "passport-jwt": "Passport (JWT)",
            "bcrypt": "bcrypt",
            "bcryptjs": "bcrypt",
            "argon2": "Argon2",
            "@node-rs/argon2": "Argon2",
        },
    ),
    (
        "npm",
        "session",
        {
            "express-session": "express-session",
            "cookie-session": "cookie-session",
            "iron-session": "iron-session",
            "@fastify/session": "@fastify/session",
            "@fastify/secure-session": "@fastify/secure-session",
            "koa-session": "koa-session",
        },
    ),
    (
        "npm",
        "jwt",
        {
            "jsonwebtoken": "jsonwebtoken",
            "jose": "jose",
            "express-jwt": "express-jwt",
            "@fastify/jwt": "@fastify/jwt",
            "@nestjs/jwt": "@nestjs/jwt",
            "jwt-decode": "jwt-decode (decode only)",
        },
    ),
    (
        "npm",
        "oauth-oidc",
        {
            "openid-client": "openid-client",
            "passport-oauth2": "Passport OAuth2",
            "simple-oauth2": "simple-oauth2",
            "oidc-provider": "oidc-provider",
            "@azure/msal-node": "MSAL",
            "google-auth-library": "Google Auth",
        },
    ),
    (
        "npm",
        "authz",
        {
            "permitio": "Permit.io",
            "@casl/ability": "CASL",
            "casbin": "Casbin",
            "@openfga/sdk": "OpenFGA",
            "@cerbos/grpc": "Cerbos",
            "@cerbos/http": "Cerbos",
            "accesscontrol": "AccessControl",
            "@styra/opa": "OPA",
            "oso": "Oso",
            "oso-cloud": "Oso Cloud",
            "@cedar-policy/cedar-wasm": "Cedar",
            "@aws-sdk/client-verifiedpermissions": "Amazon Verified Permissions",
            "@authzed/authzed-node": "SpiceDB",
            "@permify/permify-node": "Permify",
        },
    ),
    (
        "npm",
        "agent-framework",
        {
            "ai": "Vercel AI SDK",
            "langchain": "LangChain",
            "@langchain/core": "LangChain",
            "@langchain/langgraph": "LangGraph",
            "@openai/agents": "OpenAI Agents SDK",
            "openai": "OpenAI SDK",
            "@anthropic-ai/sdk": "Anthropic SDK",
            "@anthropic-ai/claude-agent-sdk": "Claude Agent SDK",
            "@mastra/core": "Mastra",
            "llamaindex": "LlamaIndex",
        },
    ),
    (
        "npm",
        "mcp",
        {
            "@modelcontextprotocol/sdk": "MCP TypeScript SDK",
            "@modelcontextprotocol/server": "MCP TypeScript SDK v2",
            "@modelcontextprotocol/express": "MCP TypeScript SDK v2 (Express)",
            "fastmcp": "FastMCP (TS)",
            "mcp-handler": "mcp-handler",
            "@vercel/mcp-adapter": "Vercel MCP adapter",
        },
    ),
    (
        "npm",
        "orm",
        {
            "@prisma/client": "Prisma",
            "prisma": "Prisma",
            "mongoose": "Mongoose",
            "typeorm": "TypeORM",
            "sequelize": "Sequelize",
            "drizzle-orm": "Drizzle",
            "knex": "Knex",
            "kysely": "Kysely",
            "@mikro-orm/core": "MikroORM",
            "pg": "node-postgres",
            "mysql2": "mysql2",
        },
    ),
    (
        "npm",
        "rate-limit",
        {
            "express-rate-limit": "express-rate-limit",
            "rate-limiter-flexible": "rate-limiter-flexible",
            "@fastify/rate-limit": "@fastify/rate-limit",
            "@nestjs/throttler": "@nestjs/throttler",
            "@upstash/ratelimit": "Upstash Ratelimit",
            "hono-rate-limiter": "hono-rate-limiter",
            "express-slow-down": "express-slow-down",
            "express-brute": "express-brute",
        },
    ),
    (
        "npm",
        "validation",
        {
            "zod": "Zod",
            "joi": "Joi",
            "yup": "Yup",
            "class-validator": "class-validator",
            "ajv": "Ajv",
            "valibot": "Valibot",
            "@sinclair/typebox": "TypeBox",
        },
    ),
    (
        "npm",
        "web-security",
        {
            "helmet": "Helmet",
            "cors": "cors",
            "csurf": "csurf (deprecated)",
            "csrf-csrf": "csrf-csrf",
            "@fastify/csrf-protection": "@fastify/csrf-protection",
        },
    ),
    (
        "pypi",
        "web-framework",
        {
            "fastapi": "FastAPI",
            "flask": "Flask",
            "django": "Django",
            "djangorestframework": "Django REST Framework",
            "django-ninja": "Django Ninja",
            "starlette": "Starlette",
            "litestar": "Litestar",
            "sanic": "Sanic",
            "quart": "Quart",
            "aiohttp": "aiohttp",
            "tornado": "Tornado",
            "falcon": "Falcon",
            "pyramid": "Pyramid",
        },
    ),
    (
        "pypi",
        "authn",
        {
            "flask-login": "Flask-Login",
            "django-allauth": "django-allauth",
            "fastapi-users": "FastAPI Users",
            "flask-security-too": "Flask-Security",
            "social-auth-app-django": "Python Social Auth",
            "flask-httpauth": "Flask-HTTPAuth",
            "django-otp": "django-otp",
            "pyotp": "PyOTP",
            "passlib": "passlib",
            "bcrypt": "bcrypt",
            "argon2-cffi": "Argon2",
            "supabase": "Supabase",
            "firebase-admin": "Firebase Admin",
            "auth0-python": "Auth0",
            "clerk-backend-api": "Clerk",
            "workos": "WorkOS",
        },
    ),
    ("pypi", "session", {"flask-session": "Flask-Session"}),
    (
        "pypi",
        "jwt",
        {
            "pyjwt": "PyJWT",
            "python-jose": "python-jose",
            "djangorestframework-simplejwt": "Simple JWT",
            "flask-jwt-extended": "Flask-JWT-Extended",
            "jwcrypto": "jwcrypto",
            "joserfc": "joserfc",
        },
    ),
    (
        "pypi",
        "oauth-oidc",
        {
            "authlib": "Authlib",
            "oauthlib": "oauthlib",
            "requests-oauthlib": "requests-oauthlib",
            "mozilla-django-oidc": "mozilla-django-oidc",
            "django-oauth-toolkit": "Django OAuth Toolkit",
            "msal": "MSAL",
            "google-auth": "Google Auth",
        },
    ),
    (
        "pypi",
        "authz",
        {
            "permit": "Permit.io",
            "casbin": "Casbin",
            "pycasbin": "Casbin",
            "django-guardian": "django-guardian",
            "rules": "django-rules",
            "openfga-sdk": "OpenFGA",
            "cerbos": "Cerbos",
            "oso": "Oso",
            "oso-cloud": "Oso Cloud",
            "cedarpy": "Cedar",
            "django-role-permissions": "django-role-permissions",
            "flask-principal": "Flask-Principal",
            "authzed": "SpiceDB",
            "permify": "Permify",
        },
    ),
    (
        "pypi",
        "agent-framework",
        {
            "langchain": "LangChain",
            "langchain-core": "LangChain",
            "langgraph": "LangGraph",
            "openai-agents": "OpenAI Agents SDK",
            "openai": "OpenAI SDK",
            "anthropic": "Anthropic SDK",
            "claude-agent-sdk": "Claude Agent SDK",
            "crewai": "CrewAI",
            "autogen-agentchat": "AutoGen",
            "pyautogen": "AutoGen",
            "llama-index": "LlamaIndex",
            "pydantic-ai": "Pydantic AI",
            "google-adk": "Google ADK",
            "semantic-kernel": "Semantic Kernel",
            "smolagents": "smolagents",
            "agno": "Agno",
        },
    ),
    ("pypi", "mcp", {"mcp": "MCP Python SDK", "fastmcp": "FastMCP"}),
    (
        "pypi",
        "orm",
        {
            "sqlalchemy": "SQLAlchemy",
            "sqlmodel": "SQLModel",
            "tortoise-orm": "Tortoise ORM",
            "peewee": "peewee",
            "pymongo": "PyMongo",
            "motor": "Motor",
            "beanie": "Beanie",
            "mongoengine": "MongoEngine",
            "psycopg2": "psycopg2",
            "psycopg2-binary": "psycopg2",
            "psycopg": "psycopg",
            "asyncpg": "asyncpg",
        },
    ),
    (
        "pypi",
        "rate-limit",
        {
            "slowapi": "SlowAPI",
            "flask-limiter": "Flask-Limiter",
            "django-ratelimit": "django-ratelimit",
            "django-axes": "django-axes",
            "fastapi-limiter": "fastapi-limiter",
        },
    ),
    ("pypi", "validation", {"pydantic": "Pydantic", "marshmallow": "marshmallow"}),
    (
        "pypi",
        "web-security",
        {
            "flask-wtf": "Flask-WTF",
            "django-cors-headers": "django-cors-headers",
            "flask-cors": "Flask-CORS",
            "flask-talisman": "Flask-Talisman",
        },
    ),
]:
    LIBRARIES.update(_entries(_eco, _cat, _items))


@dataclass(frozen=True)
class Advisory:
    ecosystem: str
    package: str
    affected: str
    ids: Tuple[str, ...]
    summary: str
    condition: Optional[str] = None
    fixed: str = ""


ADVISORIES: List[Advisory] = [
    Advisory(
        "npm",
        "jsonwebtoken",
        "<9.0.0",
        ("CVE-2022-23540", "CVE-2022-23541", "CVE-2022-23539"),
        "Signature validation bypass without explicit algorithms, RS/HS key confusion, and insecure legacy key types.",
        fixed="9.0.0",
    ),
    Advisory(
        "npm",
        "express-jwt",
        "<6.0.0",
        ("CVE-2020-15084",),
        "Authorization bypass when the algorithms option is not specified.",
        fixed="6.0.0",
    ),
    Advisory(
        "npm",
        "passport",
        "<0.6.0",
        ("CVE-2022-25896",),
        "Session fixation: the session is not regenerated on login.",
        fixed="0.6.0",
    ),
    *[
        Advisory(
            "npm",
            "next",
            spec,
            ("CVE-2025-29927",),
            "Middleware can be bypassed with the x-middleware-subrequest header on self-hosted deployments.",
            condition="nextjs-middleware-auth",
            fixed=fixed,
        )
        for spec, fixed in [
            (">=11.1.4,<12.3.5", "12.3.5"),
            (">=13.0.0,<13.5.9", "13.5.9"),
            (">=14.0.0,<14.2.25", "14.2.25"),
            (">=15.0.0,<15.2.3", "15.2.3"),
        ]
    ],
    Advisory(
        "pypi",
        "python-jose",
        "<=3.5.0",
        ("CVE-2026-85394",),
        "HS256 forgery using a public key when algorithms are not restricted; no fixed release. Migrate to PyJWT or joserfc.",
        condition="jose-unrestricted-alg",
        fixed="",
    ),
    Advisory(
        "pypi",
        "python-jose",
        "<3.4.0",
        ("CVE-2024-33663", "CVE-2024-33664"),
        "Algorithm confusion with OpenSSH ECDSA keys and JWE decompression bomb.",
        fixed="3.4.0",
    ),
    Advisory(
        "pypi",
        "pyjwt",
        "<2.4.0",
        ("CVE-2022-29217",),
        "Algorithm confusion when every algorithm is allowed during decode.",
        fixed="2.4.0",
    ),
]

_NUM = re.compile(r"\d+(?:\.\d+)*")


def parse_version(text: Optional[str]) -> Optional[Tuple[int, ...]]:
    if not text:
        return None
    match = _NUM.search(text)
    if not match:
        return None
    parts = tuple(int(p) for p in match.group(0).split("."))
    return parts + (0,) * (3 - len(parts)) if len(parts) < 3 else parts


def _cmp(a: Tuple[int, ...], b: Tuple[int, ...]) -> int:
    width = max(len(a), len(b))
    a = a + (0,) * (width - len(a))
    b = b + (0,) * (width - len(b))
    return (a > b) - (a < b)


def version_matches(version: Optional[str], spec: str) -> bool:
    current = parse_version(version)
    if current is None:
        return False
    for clause in spec.split(","):
        clause = clause.strip()
        match = re.match(r"(<=|>=|==|<|>)\s*(.+)", clause)
        if not match:
            return False
        op, bound_text = match.groups()
        bound = parse_version(bound_text)
        if bound is None:
            return False
        c = _cmp(current, bound)
        ok = {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "==": c == 0}[op]
        if not ok:
            return False
    return True


def advisories_for(ecosystem: str, package: str, version: Optional[str]) -> List[Advisory]:
    return [
        adv
        for adv in ADVISORIES
        if adv.ecosystem == ecosystem and adv.package == package and version_matches(version, adv.affected)
    ]


def lookup(ecosystem: str, name: str) -> Optional[Tuple[str, str]]:
    return LIBRARIES.get((ecosystem, name))
