"""Tests for lightweight schema/model ownership and enum cardinality extraction."""

import textwrap
import unittest
import warnings
from pathlib import Path

from tests import helpers as _helpers  # noqa: F401
from permiscope.config import Config
from permiscope.files import FileSet
from permiscope.schema import build_schema_index


class SchemaIndexTests(unittest.TestCase):
    def _index(self, files):
        mapping = {k: textwrap.dedent(v).encode("utf-8") for k, v in files.items()}
        return build_schema_index(FileSet.from_mapping(Path("/virtual"), mapping, Config(), "memory"))

    def test_prisma_ownership_closure_and_unowned_catalog(self):
        idx = self._index({
            "prisma/schema.prisma": """
                enum MisconceptionCode {
                  SIGN_ERROR
                  FRACTION_ADD
                  ORDER_OPS
                }

                model User {
                  id String @id
                }

                model Session {
                  id String @id
                  userId String
                  user User @relation(fields: [userId], references: [id])
                }

                model SessionNote {
                  id String @id
                  sessionId String
                  session Session @relation(fields: [sessionId], references: [id])
                }

                model MisconceptionCounter {
                  sessionId String
                  misconceptionCode MisconceptionCode
                  @@id([sessionId, misconceptionCode])
                }

                model CurriculumUnit {
                  id String @id
                  title String
                }
            """,
        })
        self.assertTrue(bool(idx.models))
        self.assertFalse(idx.is_unowned("Session"))
        self.assertFalse(idx.is_unowned("sessionNote"))
        self.assertTrue(idx.is_unowned("CurriculumUnit"))
        self.assertTrue(idx.is_unowned("curriculumUnit"))
        self.assertFalse(idx.is_unowned("UnknownModel"))
        self.assertTrue(idx.is_enum_bounded_child("misconceptionCounter", ["sessionId"]))
        self.assertFalse(idx.is_enum_bounded_child("SessionNote", ["sessionId"]))

    def test_python_orm_models_and_no_syntax_warnings(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            idx = self._index({
                "app/models.py": r'''
                    from sqlalchemy.orm import DeclarativeBase
                    class Base(DeclarativeBase):
                        pass
                    class Invoice(Base):
                        user_id = Column(Integer, ForeignKey("users.id"))
                    class TopicCatalog(Base):
                        slug = Column(String)
                        note = "\d+"
                ''',
            })
        self.assertEqual([], [w for w in caught if issubclass(w.category, SyntaxWarning)])
        self.assertFalse(idx.is_unowned("Invoice"))
        self.assertTrue(idx.is_unowned("TopicCatalog"))

    def test_sql_ddl_rls_drizzle_and_typeorm(self):
        idx = self._index({
            "migrations/001.sql": """
                CREATE TABLE public.accounts (
                    id uuid PRIMARY KEY,
                    email text NOT NULL
                );
                CREATE TABLE public.notes (
                    id uuid PRIMARY KEY,
                    account_id uuid REFERENCES public.accounts(id),
                    body text
                );
                CREATE TABLE public.faq_items (
                    id uuid PRIMARY KEY,
                    title text
                );
                ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
            """,
            "src/db/schema.ts": """
                export const entries = pgTable('entries', {
                  id: uuid('id').primaryKey(),
                  ownerId: uuid('owner_id').references(() => accounts.id),
                  ssn: text('ssn'),
                });
            """,
            "src/entities/widget.ts": """
                @Entity('widgets')
                export class Widget {
                  @ManyToOne(() => Account)
                  account: Account;
                  apiKey: string;
                }
            """,
        })
        self.assertFalse(idx.is_unowned("notes"))
        self.assertTrue(idx.is_unowned("faq_items"))
        self.assertTrue(idx.has_rls("notes"))
        self.assertFalse(idx.has_rls("faq_items"))
        self.assertTrue(idx.is_sensitive("accounts"))
        self.assertTrue(idx.is_sensitive("entries"))
        self.assertTrue(idx.is_sensitive("Widget"))
        self.assertFalse(idx.is_sensitive("faq_items"))
        self.assertFalse(idx.is_unowned("entries"))
        self.assertFalse(idx.is_unowned("Widget"))


if __name__ == "__main__":
    unittest.main()
