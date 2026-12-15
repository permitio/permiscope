"""Tests for lightweight schema/model ownership and enum cardinality extraction."""

import textwrap
import time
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


    def test_a_table_reads_the_same_whatever_ends_the_statement(self):
        ends = (");", ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='(a;b';", ") WITHOUT ROWID;", ") STRICT, WITHOUT ROWID;",
                ") PARTITION BY RANGE (id) (PARTITION p0 VALUES LESS THAN (10));", ")\nGO", ")")
        for end in ends:
            with self.subTest(end=end):
                idx = self._index({"schema.sql": "CREATE TABLE `categories` (\n  id int NOT NULL,\n  price numeric(10,2)\n" + end
                                   + "\nCREATE TABLE `orders` (\n  id int NOT NULL,\n  user_id int NOT NULL,\n  email text\n" + end + "\n"})
                self.assertEqual({"id", "price"}, set(idx.lookup("category").fields))
                self.assertTrue(idx.is_unowned("category"))
                self.assertFalse(idx.is_sensitive("category"))
                self.assertFalse(idx.is_unowned("order"), "a table with an owner keeps it")
                self.assertTrue(idx.is_sensitive("order"))

    def test_brackets_and_markers_in_sql_text_are_not_structure(self):
        idx = self._index({"schema.sql": """
            CREATE TABLE labels (
                open text DEFAULT '(',   -- one ( here; and 'a quote
                dash text DEFAULT '--', /* ); */ closing text DEFAULT ');',
                "odd ) name" text,
                path text DEFAULT 'it\\'s ('' ',
                note text COMMENT 'a, email text, user_id int'
            );
            CREATE TABLE notes (id int, account_id int);
            # don't
            CREATE TABLE faq (id int, email text);
            """})
        self.assertEqual({"open", "dash", "closing", "path", "note"}, set(idx.lookup("labels").fields))
        self.assertTrue(idx.is_unowned("labels"))
        self.assertFalse(idx.is_sensitive("labels"))
        self.assertFalse(idx.is_unowned("notes"))
        self.assertTrue(idx.is_sensitive("faq"), "a stray quote hides only its own line")

    def test_a_table_that_never_ends_does_not_take_the_next_one(self):
        idx = self._index({"a.sql": "CREATE TABLE faq (\n  id int,\nCREATE TABLE notes (\n  user_id int\n);\n",
                           "b.prisma": "model Topic {\n  id Int\nmodel Entry {\n  userId Int\n}\n",
                           "c.ts": "pgTable('hint', {\n  id: uuid('id'),\npgTable('memo', {\n  userId: uuid('user_id'),\n});\n"})
        for name in ("faq", "Topic", "hint"):
            self.assertIsNone(idx.lookup(name), name)
        for name in ("notes", "Entry", "memo"):
            self.assertIsNotNone(idx.lookup(name), name)
            self.assertFalse(idx.is_unowned(name), name)

    def test_many_models_that_never_end_take_linear_time(self):
        start = time.perf_counter()
        self.assertEqual({}, self._index({"a.prisma": "model A {\n" * 20_000}).models)
        self.assertLess(time.perf_counter() - start, 4)

    def test_options_and_methods_do_not_end_a_js_model_or_add_columns(self):
        idx = self._index({
            "src/schema.ts": """
                export const topics = pgTable('topics', {
                  kind: text('kind', { enum: ['a', 'b'] }),
                  url: text('url').default('https://x.example/{'),
                  meta: jsonb('meta').$type<{
                    email: string;
                  }>(),
                });
                export const memos = pgTable('memos', {
                  kind: text('kind', { enum: ['a'] }),
                  ownerId: uuid('owner_id'),
                  ssn: text('ssn'),
                }, (t) => ({ idx: index('i').on(t.kind) }));
            """,
            "src/entities.ts": """
                @Entity({ name: 'badges', schema: 'public' })
                @Index(['kind'], { unique: true })
                export class Badge {
                  @Column({
                    type: 'varchar',
                  })
                  kind: string;
                  describe() {
                    const x = {
                      email: this.kind,
                    };
                  }
                }
                @Entity()
                export class Note {
                  @Column({
                    nullable: true,
                  })
                  title: string;
                  apiKey: string;
                  ownerId: string;
                }
            """,
        })
        self.assertEqual({"kind", "url", "meta"}, set(idx.lookup("topics").fields))
        self.assertTrue(idx.is_unowned("topics"))
        self.assertFalse(idx.is_sensitive("topics"))
        self.assertFalse(idx.is_unowned("memos"))
        self.assertTrue(idx.is_sensitive("memos"))
        self.assertIs(idx.lookup("badges"), idx.lookup("Badge"))
        self.assertEqual({"kind"}, set(idx.lookup("Badge").fields))
        self.assertTrue(idx.is_unowned("Badge"))
        self.assertFalse(idx.is_unowned("Note"))
        self.assertTrue(idx.is_sensitive("Note"))

if __name__ == "__main__":
    unittest.main()
