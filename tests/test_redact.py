import time
import unittest

import tests.helpers  # noqa: F401  (sys.path)

from permiscope.redact import _MASKED_FORMATS, SECRET_PATTERNS, redact, redact_line

AWS = "AKIA" + "IOSFODNN7EXAMPLE"
GITHUB = "ghp_" + "a" * 36
SLACK = "xoxb-" + "1234567890-abcdefghij"
STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
OPENAI = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz012345"
ANTHROPIC = "sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz"
GOOGLE = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"
PERMIT = "permit_key_" + "abcdefghijklmnopqrstuvwxyz"
JWT = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjMifQ" + ".dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"

# Made-up values, assembled here so that no committed line looks like a live credential.
BODY = "Kd93jfLq0aZx81mPwTy5" + "Vb2NcRg6HsUe4oJi"
HEX = "0123456789abcdef" * 2
PW = "S3cr3t" + "Pw9xyz"
MORE_FORMATS = {
    "GitLab": "glpat-" + BODY[:20], "npm": "npm_" + BODY, "PyPI": "pypi-" + BODY, "Slack app": "xapp-1-A0-" + BODY,
    "Slack webhook": "https://hooks.slack.com/services/T0AB/B0AB/" + BODY, "Slack rotated": "xoxe.xoxp-1-" + BODY,
    "Stripe webhook": "whsec_" + BODY, "Google OAuth client": "GOCSPX-" + BODY, "Google OAuth token": "ya29." + BODY,
    "SendGrid": "SG." + BODY[:22] + "." + BODY, "Hugging Face": "hf_" + BODY, "DigitalOcean": "dop_v1_" + HEX * 2,
    "Databricks": "dapi" + HEX, "Vault": "hvs." + BODY, "Shopify": "shpat_" + HEX, "Linear": "lin_api_" + BODY,
    "Azure storage": "AccountName=x;AccountKey=" + BODY + "==;EndpointSuffix=core",
    "Permit with underscore": "permit_key_abc_" + BODY, "Permit with dash": "permit_key_" + BODY[:6] + "-" + BODY,
    "unsigned JWT": "eyJhbGciOiJub25lIn0.eyJzdWIi" + BODY + ".",
    "JWE": "eyJhbGciOiJSU0EifQ." + BODY + "." + BODY + "." + BODY + "." + BODY,
    "Basic header": "Authorization: Basic " + BODY, "Bearer header": "Authorization: Bearer " + BODY,
    "URL without user": f"redis://:{PW}@cache:6379/0", "URL upper-case scheme": f"POSTGRES://admin:{PW}@db/app",
    "URL with @ in password": f"postgres://admin:a@{PW}@db:5432/app", "URL with / in password": f"postgres://admin:a/{PW}@db/app",
    "URL with only a token": f"https://{BODY}@github.com/o/r.git",
    "ADO.NET": f"Server=db;User Id=sa;Password={PW};", "libpq": f"host=db user=app password={PW} dbname=x",
    "query parameter": f"https://api.example.test/v1?api_key={PW}&x=1",
}
STRUCTURES = [
    "password = f'{}'", "password = b'{}'", "password: str = '{}'", "const password: string = '{}';", "passwd: ' {}'",
    "if password == '{}':", "if (apiKey === '{}') next();", "SECRET = ('{}')", "API_KEYS = ['x1y2z3w4', '{}']",
    "session({{ secret: ['{}'] }})", "passphrase = '{}'", "SIGNING_KEY = '{}'", "jwtKey: '{}',", "ENCRYPTION_KEY='{}'",
    "const opts = {{ sessionKey: '{}', cookieKey: \"{}\", hmac: `{}` }};", "secret = 'a1b2c3' + '{}'", "password = \"{}'s\"",
    "password = \"\"\"{}\"\"\"", "SECRET_KEY = config('SECRET_KEY', default='{}')", "X = env.str('OTHER_SECRET', '{}')",
    "X = env('SECRET_THIRD', '{}')", "os.environ.setdefault('DB_PASSWORD', '{}')", "x = os.environ['X_TOKEN'] or '{}'",
    "x = os.getenv('JWT_SIGNING') or '{}'", "const k = process.env['HMAC_PRIVATE'] ?? '{}';",
    "const k = process.env.SESSION_KEY || '{}';", "const {{ JWT_SECRET = '{}' }} = process.env", "secret_key: str = Field('{}')",
    "secret = Buffer.from('{}')", "jwt.encode({{'sub': u, 'role': 'x'}}, '{}', algorithm='HS256')", "jwt.decode(t, key='{}')",
    "jwt.verify(t, Buffer.from('{}', 'base64'))", "jwt.verify(t, new TextEncoder().encode('{}'))", "jwt.decode(t, bytes('{}', 'utf-8'))",
    "jwt.sign(p, crypto.createSecretKey(Buffer.from('{}', 'hex')))", "jwt.decode(t, base64.b64decode('{}'))",
    "jwt.sign({{ sub: u.id, role: 'admin' }}, \"{}\", {{ expiresIn: '1h' }})", "headers={{'X-API-Key': '{}'}}",
    "headers = {{'Authorization': 'Token {}'}}", "export API_KEY={}", "DB_PASSWORD={}", "  - SECRET_KEY={}", "SECRET = '{}",
]


class Redact(unittest.TestCase):
    def test_more_formats_redacted(self):
        for name, secret in MORE_FORMATS.items():
            for line in (f'x("{secret}")', f"# {secret}", secret):
                with self.subTest(format=name, line=line[:30]):
                    out = redact_line(line)
                    for part in (BODY[-14:], BODY[:14], HEX, PW):
                        self.assertNotIn(part, out)

    def test_secret_names_redact_the_literal_however_it_is_written(self):
        for template in STRUCTURES:
            with self.subTest(template=template):
                self.assertNotIn(PW, redact_line(template.format(*[PW] * 3)))

    def test_private_keys_leave_no_body_behind(self):
        for kind in ("RSA PRIVATE KEY", "EC PRIVATE KEY", "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK"):
            for newline in ("\\n", "\\r\\n", "\n"):
                pem = f"-----BEGIN {kind}-----{newline}MIIE{BODY}{newline}{BODY}=={newline}-----END {kind}-----{newline}"
                for line in (pem, f'FIREBASE_KEY="{pem}"', f'{{"private_key": "{pem}", "x": 1}}', f"const k = '{pem}';", pem[:60]):
                    with self.subTest(kind=kind, line=line[:30]):
                        out = redact_line(line)
                        self.assertNotIn(BODY[:14], out)
                        self.assertNotIn(BODY[-14:], out)
        excerpt = f"1 | KEY = -----BEGIN RSA PRIVATE KEY-----\n2 | {BODY}\n3 | -----END RSA PRIVATE KEY-----\n4 | x = 1"
        self.assertNotIn(BODY, redact(excerpt))
        self.assertIn("4 | x = 1", redact(excerpt))

    def test_a_block_is_masked_across_its_lines_and_keeps_their_number(self):
        block = (f"a = 1\nKEY = '-----BEGIN PRIVATE KEY-----\n{BODY}\n-----END PRIVATE KEY-----'\n"
                 f"b = jwt.encode(\n            payload,\n            '{PW}',\n            algorithm='HS256')\nc = 'shown'")
        out = redact(block).split("\n")
        self.assertEqual(len(block.split("\n")), len(out))
        self.assertNotIn(BODY, "\n".join(out))
        self.assertNotIn(PW, "\n".join(out))
        self.assertEqual(["a = 1", "            algorithm='HS256')", "c = 'shown'"], [out[0], out[7], out[8]])

    def test_blocks_take_linear_time(self):
        start = time.perf_counter()
        for run in ("'-----BEGIN PRIVATE KEY-----'\n", "jwt.sign(\n"):
            redact(run * (300_000 // len(run)))
        self.assertLess(time.perf_counter() - start, 10.0)

    def test_a_literal_that_holds_a_known_format_is_masked_whole(self):
        self.assertEqual('private_key: "«redacted»"', redact_line(f'private_key: "abc {AWS} tail"'))

    def test_redacting_twice_changes_nothing(self):
        for line in [t.format(*[PW] * 3) for t in STRUCTURES] + list(MORE_FORMATS.values()):
            with self.subTest(line=line[:40]):
                once = redact_line(line)
                self.assertEqual(once, redact_line(once))

    def test_long_lines_take_linear_time(self):
        runs = ["a.", "a-", "a[", "'a", "pwd.", "secret", "process.env.KEY", "process.env.KEYKEY", "http://", "x:y@", "jwt.sign(",
                "jwt.sign({", "-----BEGIN PRIVATE KEY-----", "eyJaaaaaaaaa.", "password=", "password='", "token: ", "Bearer ",
                "AccountKey=", "a=b;"]
        start = time.perf_counter()
        for run in runs:
            out = redact_line(run * (1_000_000 // len(run)) + "x")
            self.assertLess(len(out), 5_000)
        self.assertLess(time.perf_counter() - start, 2.0)

    def test_known_formats_redacted(self):
        for secret in (AWS, GITHUB, SLACK, STRIPE, OPENAI, ANTHROPIC, GOOGLE, PERMIT, JWT):
            with self.subTest(secret=secret[:8]):
                out = redact_line(f'const k = "{secret}";')
                self.assertNotIn(secret, out)
                self.assertIn("«redacted»", out)

    def test_private_key_header_redacted(self):
        out = redact_line("-----BEGIN RSA PRIVATE KEY-----MIIEow")
        self.assertNotIn("MIIEow", out)

    def test_generic_assignment_redacted(self):
        self.assertEqual('password = "«redacted»"', redact_line('password = "hunter22"'))
        self.assertEqual("secret: '«redacted»',", redact_line("secret: 'keyboard cat',"))

    def test_env_fallback_redacted(self):
        self.assertEqual(
            'SECRET_KEY = os.getenv("SECRET_KEY", "«redacted»")', redact_line('SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret")')
        )
        self.assertEqual(
            "const s = process.env.JWT_SECRET || '«redacted»';", redact_line("const s = process.env.JWT_SECRET || 'dev-secret-change-me';")
        )

    def test_url_credentials_redacted(self):
        self.assertEqual("postgres://app:«redacted»@db:5432/x", redact_line("postgres://app:pa55word@db:5432/x"))

    def test_keys_passed_positionally_redacted(self):
        cases = {
            "const user = jwt.verify(token, 'hunter2-signing-key');": "const user = jwt.verify(token, '«redacted»');",
            "jwt.sign({ sub: user.id }, \"shh-its-a-secret\", { expiresIn: '1h' })":
                "jwt.sign({ sub: user.id }, \"«redacted»\", { expiresIn: '1h' })",
            "jwt.verify(req.headers.authorization.slice(7), `literal-key`)": "jwt.verify(req.headers.authorization.slice(7), `«redacted»`)",
            'claims = jwt.decode(token, "dev-only-key", algorithms=["HS256"])': 'claims = jwt.decode(token, "«redacted»", algorithms=["HS256"])',
            "sig = hmac.new(b'webhook-shared-key', body, hashlib.sha256)": "sig = hmac.new(b'«redacted»', body, hashlib.sha256)",
            "crypto.createHmac('sha256', 'whsec-literal').update(body)": "crypto.createHmac('sha256', '«redacted»').update(body)",
            "app.use(cookieParser('cookie-signing-key'));": "app.use(cookieParser('«redacted»'));",
            "const key = new TextEncoder().encode('jose-hs256-key');": "const key = new TextEncoder().encode('«redacted»');",
        }
        for line, want in cases.items():
            with self.subTest(line=line):
                self.assertEqual(want, redact_line(line))

    def test_ordinary_code_untouched(self):
        for line in ("const userId = req.params.id;", "if token is None:", "secret: process.env.SESSION_SECRET,", 'password = ""',
                     "jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] })",
                     "jwt.verify(token, Buffer.from(process.env.JWT_SECRET, 'base64'))", "jwt.verify(token, config.get('jwt.secret'))",
                     'jwt.decode(token, options={"verify_signature": False})', "jwt.decode(token, key, algorithms=['RS256'])",
                     "crypto.createHmac('sha256', secret)", "new TextEncoder().encode(process.env.AUTH_SECRET)",
                     "token = request.headers.get('Authorization')", "user = authenticate(username=username, password=password)",
                     "client(api_key=settings.API_KEY, password=password)", "if (payload.tokenType !== 'refresh') throw new Error()",
                     "    password=password,", "const header = `Bearer ${token}`;", "# Bearer authentication is required",
                     "import x from 'https://cdn.example.test/npm/react@18.3.1/index.js'", "git@github.com:o/r.git",
                     "fetch('https://registry.example.test:8443/@scope/pkg')", "url = f'{base}?token={token}'",
                     "const token = await getToken({ req });", "SECRET_KEY = os.environ['SECRET_KEY']",
                     "class Token(BaseModel): token_type: str", "signingAlgorithm: 'RS256'",
                     "jwt.sign({ sub: u.id, role: 'admin' }, key)", "pkg --hash=sha256:" + HEX * 2, "requireRole('admin')",
                     "password: string;", "app.post('/auth/token', issue)"):
            with self.subTest(line=line):
                self.assertEqual(line, redact_line(line))

    def test_dependency_versions_untouched(self):
        for line in ('"jsonwebtoken": "^8.5.1",', '"jsonwebtoken": "9.0.2"', '"csrf-token": ">=1.0.0 <2"',
                     '"jsonwebtoken": "5.0.0-beta.3"', '"jsonwebtoken": "latest"'):
            with self.subTest(line=line):
                self.assertEqual(line, redact_line(line))

    def test_version_lookalike_secrets_still_redacted(self):
        for line in ('password = "1.0-MySecretPass"', 'api_key = "12345678"', 'token = "1.2.3.4.5"'):
            with self.subTest(line=line):
                self.assertIn("«redacted»", redact_line(line))


class EveryFormat(unittest.TestCase):
    """Each known format is masked by itself, where no name or call around it says it is a secret."""

    ALONE = (AWS, GITHUB, SLACK, STRIPE, "sk_test_" + BODY[:24], "SK" + HEX, OPENAI, ANTHROPIC,
             "sk-helicone-" + BODY[:20], "sk-or-v1-" + BODY[:24], GOOGLE, PERMIT, JWT)

    def test_masked_without_a_telling_name(self):
        for secret in self.ALONE:
            with self.subTest(secret=secret[:8]):
                self.assertEqual("connect('«redacted»')", redact_line(f"connect('{secret}')"))

    def test_every_pattern_has_a_sample(self):
        samples = [*self.ALONE, *MORE_FORMATS.values(), f"-----BEGIN PRIVATE KEY-----{BODY}"]
        for pattern in [p for _, p in SECRET_PATTERNS] + _MASKED_FORMATS:
            with self.subTest(pattern=pattern.pattern[:40]):
                self.assertTrue(any(pattern.search(sample) for sample in samples))


if __name__ == "__main__":
    unittest.main()
