"""Lightweight schema model index (Prisma, SQLAlchemy, Django) for ownership and cardinality inference.

Reads schema files already loaded in ``FileSet`` (no execution, standard library only). Used by authorization and
agentic rules to tell unowned catalog/reference models from user/tenant-owned models and to recognize child tables
whose composite key bounds cardinality to a small enum.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, Iterator, List, Optional, Pattern, Set, Tuple

from . import lexer
from .extract_py import parse_source
from .files import FileSet, guard, is_test_path, language_of
from .signals import OWNER_FIELD, TENANT_FIELD

_OWNER_MODELS = {
    "user", "users", "account", "accounts", "member", "members", "membership", "memberships",
    "profile", "profiles", "customer", "customers", "patient", "patients",
    "org", "orgs", "organization", "organizations", "organisation", "organisations",
    "tenant", "tenants", "workspace", "workspaces", "team", "teams", "company", "companies",
}
_SENSITIVE_COLUMN = re.compile(
    r"(?i)^(?:email|e_?mail|phone|mobile|ssn|social_?security|tax_?id|passport|dob|date_?of_?birth|"
    r"address|street|zip_?code|postal_?code|password|password_?hash|hashed_?password|secret|"
    r"api_?key|access_?token|refresh_?token|private_?key|credit_?card|card_?number|iban|"
    r"bank_?account|salary|income|diagnosis|medical_?record)$"
)
_PY_ORM_BASES = re.compile(r"\b(?:Base|Model|SQLModel|DeclarativeBase|AbstractUser|AbstractBaseUser)\b")
# Each of these ends at the opening bracket of a block; ``_blocks`` finds the end of it.
_PRISMA_ENUM = re.compile(r"^[ \t]*enum\s+(\w+)\s*\{", re.M)
_PRISMA_MODEL = re.compile(r"^[ \t]*model\s+(\w+)\s*\{", re.M)
_SQL_CREATE_TABLE = re.compile(
    r"(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[\w\"`]+\.)?[\"`]?([A-Za-z_]\w*)[\"`]?\s*\("
)
_DRIZZLE_TABLE = re.compile(r"\b(?:pgTable|mysqlTable|sqliteTable)\s*\(\s*['\"]([A-Za-z_]\w*)['\"]\s*,\s*\{")
_TYPEORM_ENTITY = re.compile(r"@Entity\s*\(")
_PRISMA_FIELD = re.compile(r"^[ \t]*(\w+)[ \t]+([A-Za-z_]\w*)(\[\])?(\?)?(.*)$")
_PRISMA_COMPOSITE = re.compile(r"@@(?:id|unique)\s*\(\s*\[([^\[\]]+)\]")
_PRISMA_RELATION_FK = re.compile(r"@relation\s*\([^()]*\bfields\s*:\s*\[([^\[\]]+)\]")
_PRISMA_ENUM_VALUE = re.compile(r"^[ \t]*([A-Za-z_]\w*)\b")
# A quoted text ends at the end of its line at the latest, so that a stray quote does not hide the rest of a dump.
_SQL_TOKEN = re.compile(
    r"""/\*(?:[\s\S]*?\*/|[\s\S]*)|--[^\n]*|'(?:[^'\\\n]|\\[^\n])*'?|"[^"\n]*"?|`[^`\n]*`?"""
)
_SQL_COL = re.compile(r"^[ \t]*[\"`]?([A-Za-z_]\w*)[\"`]?[ \t]+([A-Za-z_]\w*)(.*)$")
_SQL_REF = re.compile(r"(?i)\bREFERENCES\s+(?:[\w\"`]+\.)?[\"`]?([A-Za-z_]\w*)[\"`]?")
_SQL_RLS = re.compile(
    r"(?i)\bALTER\s+TABLE\s+(?:ONLY\s+)?(?:[\w\"`]+\.)?[\"`]?([A-Za-z_]\w*)[\"`]?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b"
    r"|\bCREATE\s+POLICY\b(?:(?!\bCREATE\s+POLICY\b)[^\n;])*?\bON\s+(?:[\w\"`]+\.)?[\"`]?([A-Za-z_]\w*)[\"`]?"
)
_SQL_SKIP_COL = {"constraint", "primary", "foreign", "unique", "check", "index", "key"}
_DRIZZLE_COL = re.compile(r"^[ \t]*([A-Za-z_$]\w*)[ \t]*:(.*)$")
_DRIZZLE_REF = re.compile(r"\.references\s*\(\s*\(\)\s*=>\s*([A-Za-z_$]\w*)\.")
_TYPEORM_TABLE = re.compile(r"(?:^|\bname\s*:)\s*['\"]([A-Za-z_]\w*)['\"]")
_TYPEORM_CLASS = re.compile(r"\bclass\s+([A-Za-z_$]\w*)")
_TYPEORM_FIELD = re.compile(r"^[ \t]*(?:public|private|protected|readonly\s+)?([A-Za-z_$]\w*)[?!]?\s*:\s*([A-Za-z_$]\w*)")
_TYPEORM_REL = re.compile(r"@(?:ManyToOne|OneToOne)\s*\(\s*\(\)\s*=>\s*([A-Za-z_$]\w*)")


def _norm(name: str) -> str:
    """Normalize camelCase / snake_case / plural model or field names to a lookup key."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _singular_keys(name: str) -> Tuple[str, ...]:
    k = _norm(name)
    if not k:
        return ()
    out = [k]
    if k.endswith("ies") and len(k) > 3:
        out.append(k[:-3] + "y")
    elif k.endswith("s") and not k.endswith("ss") and len(k) > 2:
        out.append(k[:-1])
    return tuple(dict.fromkeys(out))


@dataclass
class SchemaModel:
    name: str
    fields: Dict[str, str] = field(default_factory=dict)  # field_name -> raw type name
    fk_targets: Set[str] = field(default_factory=set)  # normalized target model names
    composite_keys: List[Tuple[str, ...]] = field(default_factory=list)
    sensitive_fields: Set[str] = field(default_factory=set)
    direct_owner: bool = False


@dataclass
class SchemaIndex:
    models: Dict[str, SchemaModel] = field(default_factory=dict)  # normalized key -> SchemaModel
    enums: Dict[str, int] = field(default_factory=dict)  # normalized enum name -> variant count
    owned_models: Set[str] = field(default_factory=set)  # normalized model keys with direct or transitive ownership
    rls_tables: Set[str] = field(default_factory=set)  # normalized table names with PostgreSQL RLS enabled

    def lookup(self, model_name: Optional[str]) -> Optional[SchemaModel]:
        if not model_name:
            return None
        for key in _singular_keys(model_name):
            if key in self.models:
                return self.models[key]
        return None

    def model_name(self, model_name: Optional[str]) -> str:
        m = self.lookup(model_name)
        return m.name if m else (model_name or "")

    def is_unowned(self, model_name: Optional[str]) -> bool:
        """True only when the model is explicitly defined in a schema and has no direct or transitive owner/tenant."""
        m = self.lookup(model_name)
        if m is None:
            return False
        return _norm(m.name) not in self.owned_models

    def is_sensitive(self, model_name: Optional[str]) -> bool:
        """True when the schema defines PII, credential, or financial columns on this model."""
        m = self.lookup(model_name)
        return bool(m and m.sensitive_fields)

    def has_rls(self, model_name: Optional[str]) -> bool:
        """True when SQL migrations enable PostgreSQL RLS or define a policy on this table."""
        if not model_name or not self.rls_tables:
            return False
        return any(k in self.rls_tables for k in _singular_keys(model_name))

    def has_membership_model(self) -> bool:
        return any(re.search(r"member|membership", k) for k in self.models)

    def is_enum_bounded_child(self, model_name: Optional[str], filter_keys: Iterable[str],
                              max_enum: int = 100) -> bool:
        """True when a composite PK/unique constraint bounds rows per filter key to a small enum."""
        m = self.lookup(model_name)
        if m is None or not m.composite_keys:
            return False
        provided = {_norm(k) for k in filter_keys if k}
        if not provided:
            return False
        field_types = {_norm(fn): _norm(ft) for fn, ft in m.fields.items()}
        for cols in m.composite_keys:
            if len(cols) < 2:
                continue
            norm_cols = [_norm(c) for c in cols]
            missing = [c for c in norm_cols if c not in provided]
            if len(missing) != 1 or len(missing) == len(norm_cols):
                continue
            enum_type = field_types.get(missing[0], "")
            size = self.enums.get(enum_type, 0)
            if 1 <= size <= max_enum:
                return True
        return False


def build_schema_index(files: FileSet, errors: Optional[List[str]] = None) -> SchemaIndex:
    """Build a ``SchemaIndex`` from Prisma, SQL DDL/RLS, Drizzle, TypeORM, and Python ORM definitions."""
    errors = [] if errors is None else errors
    idx = SchemaIndex()
    for path in files.paths():
        if is_test_path(path):
            continue
        lang = language_of(path)
        if lang == "prisma":
            _parse_prisma(files.text(path), idx)
        elif lang == "sql":
            _parse_sql(files.text(path), idx)
        elif lang in ("javascript", "typescript"):
            text = files.text(path)
            if "Table(" in text or "@Entity" in text:
                _parse_js_models(text, idx)
        elif lang == "python":
            text = files.text(path)
            if _PY_ORM_BASES.search(text) and re.search(r"\b(?:Column|mapped_column|models\.|Field|ForeignKey)\b", text):
                with guard(errors, path, "schema indexing"):
                    _parse_python_models(text, idx)
    _compute_ownership(idx)
    return idx


def _blocks(opener: Pattern[str], clean: str, skel: str) -> Iterator[Tuple["re.Match[str]", int]]:
    """Each match of ``opener`` whose last character opens a bracket, with the index of the bracket that closes it.

    A match inside an earlier block is skipped, so every character is read once however deep a file nests."""
    done = 0
    for m in opener.finditer(clean):
        close = lexer.find_matching(skel, m.end() - 1)
        if m.start() >= done and close >= 0:
            done = close
            yield m, close


def _own_lines(clean: str, skel: str, start: int, end: int) -> Iterator[str]:
    """The lines between two brackets that do not start inside a nested bracket, such as an option or a method body."""
    depth = 0
    while start < end:
        stop = clean.find("\n", start, end)
        stop = end if stop < 0 else stop
        if depth == 0:
            yield clean[start:stop]
        depth += sum((ch in "([{") - (ch in ")]}") for ch in skel[start:stop])
        start = stop + 1


def _parse_prisma(text: str, idx: SchemaIndex) -> None:
    clean, skel, _ = lexer.lex_js(text)  # Prisma writes strings and comments as JavaScript does
    for m, close in _blocks(_PRISMA_ENUM, clean, skel):
        enum_name = _norm(m.group(1))
        variants = [
            vm.group(1) for line in clean[m.end():close].splitlines()
            if (vm := _PRISMA_ENUM_VALUE.match(line)) and not line.lstrip().startswith("@@")
        ]
        if variants:
            idx.enums[enum_name] = len(variants)
    for m, close in _blocks(_PRISMA_MODEL, clean, skel):
        name = m.group(1)
        sm = SchemaModel(name=name, direct_owner=_norm(name) in _OWNER_MODELS)
        for line in clean[m.end():close].splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("@@"):
                cm = _PRISMA_COMPOSITE.search(stripped)
                if cm:
                    cols = tuple(c.strip().split("(")[0].strip() for c in cm.group(1).split(",") if c.strip())
                    if cols:
                        sm.composite_keys.append(cols)
                continue
            fm = _PRISMA_FIELD.match(stripped)
            if not fm:
                continue
            fname, ftype, is_list, _opt, rest = fm.groups()
            sm.fields[fname] = ftype
            if _SENSITIVE_COLUMN.match(fname):
                sm.sensitive_fields.add(fname)
            if OWNER_FIELD.match(fname) or TENANT_FIELD.match(fname):
                sm.direct_owner = True
            # Only owning foreign-key relations (not reverse array relations) propagate ownership.
            if not is_list and _PRISMA_RELATION_FK.search(rest):
                target = _norm(ftype)
                sm.fk_targets.add(target)
                if target in _OWNER_MODELS:
                    sm.direct_owner = True
        idx.models[_norm(name)] = sm


def _parse_python_models(text: str, idx: SchemaIndex) -> None:
    try:
        tree = parse_source(text)
    except SyntaxError:
        return
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        if not any(_PY_ORM_BASES.search(ast.unparse(b)) for b in node.bases):
            continue
        sm = SchemaModel(name=node.name, direct_owner=_norm(node.name) in _OWNER_MODELS)
        for stmt in node.body:
            target_name: Optional[str] = None
            value: Optional[ast.AST] = None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                target_name, value = stmt.targets[0].id, stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                target_name, value = stmt.target.id, stmt.value
            if not target_name or target_name.startswith("_"):
                continue
            sm.fields[target_name] = ""
            if _SENSITIVE_COLUMN.match(target_name):
                sm.sensitive_fields.add(target_name)
            if OWNER_FIELD.match(target_name) or TENANT_FIELD.match(target_name):
                sm.direct_owner = True
            if value is not None:
                src = ast.unparse(value)
                fk = re.search(r"\bForeignKey\s*\(\s*['\"]?([A-Za-z_]\w*)", src)
                if fk:
                    fk_target = _norm(fk.group(1))
                    sm.fk_targets.add(fk_target)
                    for key in _singular_keys(fk.group(1)):
                        sm.fk_targets.add(key)
                        if key in _OWNER_MODELS:
                            sm.direct_owner = True
        if sm.fields:
            idx.models[_norm(node.name)] = sm


def _blank_sql(text: str, quotes: str) -> str:
    """Replace comments, and what stands in one of these ``quotes``, with spaces."""
    return _SQL_TOKEN.sub(lambda m: re.sub(r"[^\n]", " ", m.group()) if m.group()[0] in "/-" + quotes else m.group(), text)


def _parse_sql(text: str, idx: SchemaIndex) -> None:
    clean = _blank_sql(text, "'")
    for policy in _SQL_RLS.finditer(_blank_sql(text, "")):
        table = policy.group(1) or policy.group(2)
        if table:
            for key in _singular_keys(table):
                idx.rls_tables.add(key)
    for tm, close in _blocks(_SQL_CREATE_TABLE, clean, _blank_sql(text, "'\"`")):
        name = tm.group(1)
        sm = idx.models.get(_norm(name)) or SchemaModel(name=name, direct_owner=_norm(name) in _OWNER_MODELS)
        for line in re.split(r"[,\n]", clean[tm.end():close]):
            cm = _SQL_COL.match(line)
            if not cm:
                continue
            col, ctype, rest = cm.groups()
            if col.lower() in _SQL_SKIP_COL:
                continue
            sm.fields[col] = ctype
            if _SENSITIVE_COLUMN.match(col):
                sm.sensitive_fields.add(col)
            if OWNER_FIELD.match(col) or TENANT_FIELD.match(col):
                sm.direct_owner = True
            ref = _SQL_REF.search(rest)
            if ref:
                for key in _singular_keys(ref.group(1)):
                    sm.fk_targets.add(key)
                    if key in _OWNER_MODELS:
                        sm.direct_owner = True
        if sm.fields:
            _register(idx, name, sm)


def _parse_js_models(text: str, idx: SchemaIndex) -> None:
    clean, skel, _ = lexer.lex_js(text)
    for tm, close in _blocks(_DRIZZLE_TABLE, clean, skel):
        name = tm.group(1)
        sm = idx.models.get(_norm(name)) or SchemaModel(name=name, direct_owner=_norm(name) in _OWNER_MODELS)
        for line in _own_lines(clean, skel, tm.end(), close):
            cm = _DRIZZLE_COL.match(line)
            if not cm:
                continue
            col, rest = cm.groups()
            sm.fields[col] = ""
            if _SENSITIVE_COLUMN.match(col):
                sm.sensitive_fields.add(col)
            if OWNER_FIELD.match(col) or TENANT_FIELD.match(col):
                sm.direct_owner = True
            ref = _DRIZZLE_REF.search(rest)
            if ref:
                for key in _singular_keys(ref.group(1)):
                    sm.fk_targets.add(key)
                    if key in _OWNER_MODELS:
                        sm.direct_owner = True
        if sm.fields:
            _register(idx, name, sm)
    entities = list(_blocks(_TYPEORM_ENTITY, clean, skel))
    for (em, args_end), following in zip(entities, [m.start() for m, _ in entities[1:]] + [len(clean)]):
        cls = _TYPEORM_CLASS.search(skel, args_end, following)
        start = skel.find("{", cls.end(), following) if cls else -1
        end = lexer.find_matching(skel, start)
        if cls is None or end < 0:
            continue
        end = min(end, following)
        table = _TYPEORM_TABLE.search(clean[em.end():args_end])
        table_name = table.group(1) if table else cls.group(1)
        sm = idx.models.get(_norm(table_name)) or SchemaModel(name=cls.group(1), direct_owner=_norm(table_name) in _OWNER_MODELS)
        for rel in _TYPEORM_REL.finditer(clean, start, end):
            for key in _singular_keys(rel.group(1)):
                sm.fk_targets.add(key)
                if key in _OWNER_MODELS:
                    sm.direct_owner = True
        for line in _own_lines(clean, skel, start + 1, end):
            fm = _TYPEORM_FIELD.match(line)
            if not fm:
                continue
            col, ctype = fm.groups()
            sm.fields[col] = ctype
            if _SENSITIVE_COLUMN.match(col):
                sm.sensitive_fields.add(col)
            if OWNER_FIELD.match(col) or TENANT_FIELD.match(col):
                sm.direct_owner = True
        if sm.fields:
            _register(idx, table_name, sm)
            _register(idx, cls.group(1), sm)


def _register(idx: SchemaIndex, name: str, sm: SchemaModel) -> None:
    for key in _singular_keys(name):
        idx.models[key] = sm


def _compute_ownership(idx: SchemaIndex) -> None:
    children: Dict[str, List[str]] = {}
    for key, model in idx.models.items():
        for target in model.fk_targets:
            children.setdefault(target, []).append(key)
    pending = [k for k, m in idx.models.items() if m.direct_owner]
    while pending:
        key = pending.pop()
        if key not in idx.owned_models:
            idx.owned_models.add(key)
            pending += children.get(key, [])
