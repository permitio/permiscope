import textwrap
import unittest
from unittest import mock

import tests.helpers  # noqa: F401  (sys.path setup)

from permiscope import lexer, signals
from permiscope.config import Config
from permiscope.signals import analyze_body, classify_names, summarize_authz


def js(code, **kw):
    kw.setdefault("id_params", ["id"])
    kw.setdefault("identity_vars", [])
    return analyze_body(textwrap.dedent(code), "javascript", line_offset=0, config=Config(), **kw)


def py(code, **kw):
    kw.setdefault("id_params", [])
    kw.setdefault("identity_vars", [])
    return analyze_body(textwrap.dedent(code), "python", line_offset=0, config=Config(), **kw)


class DataOps(unittest.TestCase):
    def test_prisma_find_unique_by_param_unscoped(self):
        b = js("const inv = await prisma.invoice.findUnique({ where: { id: req.params.id } });")
        op = b.data_ops[0]
        self.assertEqual(("read", "invoice", True, False), (op.op, op.model, op.by_id, op.scoped))

    def test_scoped_by_identity(self):
        b = js("const inv = await prisma.invoice.findFirst({ where: { id: req.params.id, customerId: req.user.customerId } });")
        self.assertTrue(b.data_ops[0].by_id)
        self.assertTrue(b.data_ops[0].scoped)

    def test_identity_var_taint(self):
        b = js(
            """
            const uid = req.user.id;
            const { id } = req.params;
            const doc = await prisma.doc.findFirst({ where: { id, ownerId: uid } });
            """
        )
        self.assertTrue(b.data_ops[0].by_id)
        self.assertTrue(b.data_ops[0].scoped)

    def test_middleware_tenant_context_in_res_locals_is_identity(self):
        b = js(
            """
            const membership = res.locals.membership as Membership;
            const members = await prisma.membership.findMany({ where: { orgId: membership.orgId }, take: 50 });
            """
        )
        self.assertTrue(b.data_ops[0].scoped)

    def test_shorthand_identity_property(self):
        b = js(
            """
            const orgId = req.user!.orgId;
            const c = await prisma.customer.findFirst({ where: { id: req.params.id, orgId } });
            """
        )
        self.assertTrue(b.data_ops[0].scoped)

    def test_identity_in_data_does_not_scope_where(self):
        b = js("await prisma.doc.update({ where: { id: req.params.id }, data: { updatedBy: req.user.id } });")
        self.assertTrue(b.data_ops[0].by_id)
        self.assertFalse(b.data_ops[0].scoped)

    def test_self_lookup_is_not_by_id(self):
        b = js("const me = await prisma.user.findUnique({ where: { id: req.user.id } });")
        self.assertFalse(b.data_ops[0].by_id)

    def test_tenant_from_request(self):
        b = js("const p = await prisma.project.findMany({ where: { orgId: req.params.orgId } });", id_params=["orgId"])
        op = b.data_ops[0]
        self.assertEqual("list", op.op)
        self.assertTrue(op.tenant_from_request)
        self.assertFalse(op.scoped)

    def test_raw_body_mass_assignment(self):
        b = js("await prisma.user.update({ where: { id: req.user.id }, data: req.body });")
        self.assertTrue(b.data_ops[0].raw_body)
        parsed = js(
            """
            const parsed = schema.parse(req.body);
            await prisma.user.update({ where: { id: req.user.id }, data: parsed });
            """
        )
        self.assertFalse(parsed.data_ops[0].raw_body)

    def test_raw_body_via_request_json_var(self):
        b = js(
            """
            const body = await request.json();
            await prisma.document.create({ data: body });
            """
        )
        self.assertTrue(b.data_ops[0].raw_body)

    def test_unbounded_list(self):
        self.assertTrue(js("await prisma.invoice.findMany();").data_ops[0].unbounded)
        self.assertFalse(js("await prisma.invoice.findMany({ take: 50 });").data_ops[0].unbounded)

    def test_mongoose_and_sql_and_drizzle_ops(self):
        b = js(
            """
            const a = await Invoice.findById(req.params.id);
            const r = await pool.query('SELECT * FROM invoices WHERE id = $1', [req.params.id]);
            const d = await db.select().from(invoices).where(eq(invoices.id, req.params.id));
            await db.delete(invoices).where(eq(invoices.id, id));
            """
        )
        ops = [(o.op, o.model, o.by_id) for o in b.data_ops]
        self.assertIn(("read", "Invoice", True), ops)
        self.assertIn(("read", "invoices", True), ops)
        self.assertIn(("delete", "invoices", True), ops)
        self.assertEqual(4, len(ops))

    def test_drizzle_multiline_select_tracks_fetched_and_scopes_followup(self):
        b = js(
            """
            const user = await db
              .select()
              .from(users)
              .where(eq(users.id, Number(userId)))
              .limit(1);
            const userTeam = await db
              .select({
                teamId: teamMembers.teamId,
              })
              .from(teamMembers)
              .where(eq(teamMembers.userId, user[0].id))
              .limit(1);
            const items = await db
              .select()
              .from(invoices)
              .where(inArray(invoices.teamId, userTeam.map(t => t.teamId)));
            """
        )
        self.assertIn("user", b.fetched_names)
        self.assertIn("userTeam", b.fetched_names)
        by_model = {o.model: o for o in b.data_ops}
        self.assertTrue(by_model["teamMembers"].scoped)
        self.assertTrue(by_model["invoices"].scoped)

    def test_supabase_chain(self):
        b = js("const { data } = await supabase.from('notes').select('*').eq('id', params.id).single();")
        op = b.data_ops[0]
        self.assertEqual(("read", "notes", True), (op.op, op.model, op.by_id))

    def test_non_db_map_delete_is_not_data_op(self):
        b = js("cache.entries.delete(key); headers.get('x'); items.find(x => x.id === id);")
        self.assertEqual([], b.data_ops)


class ScopeComesFromTheFilter(unittest.TestCase):
    """Writing the caller's id into a record, or logging it, does not limit which records are reached."""

    JS_UNSCOPED = (
        "Order.findByIdAndUpdate(req.params.id, { updatedBy: req.user.id });",
        "Order.updateOne({ _id: req.params.id }, { updatedBy: req.user.id });",
        "orderRepository.update(req.params.id, { updatedBy: req.user.id });",
        "supabase.from('orders').update({ updated_by: req.user.id }).eq('id', req.params.id);",
        "knex('orders').where({ id: req.params.id }).update({ updated_by: req.user.id });",
        "db.query('UPDATE orders SET status = $1, updated_by = $2 WHERE id = $3', ['x', req.user.id, req.params.id]);",
        "db.query('UPDATE orders SET updated_by = ? WHERE id = ?', [req.user.id, req.params.id]);",
        "prisma.order.delete({ where: { id: req.params.id } }).catch(e => log.error(e, req.user.id));",
        "db.update(orders).set({ updatedBy: req.user.id }).where(eq(orders.id, req.params.id));",
        "Order.update({ updatedBy: req.user.id }, { where: { id: req.params.id } });",
    )
    JS_SCOPED = (
        "prisma.order.update({ where: { id: req.params.id, userId: req.user.id }, data: { x: 1 } });",
        "Order.findOne({ _id: req.params.id, owner: req.user.id });",
        "Order.findById(req.params.id).where('owner').equals(req.user.id);",
        "Order.updateOne({ _id: req.params.id, userId: req.user.id }, { x: 1 });",
        "supabase.from('orders').update({ x: 1 }).eq('id', req.params.id).eq('user_id', req.user.id);",
        "knex('orders').where({ id: req.params.id, user_id: req.user.id }).del();",
        "db.query('DELETE FROM orders WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);",
        "db.query('UPDATE orders SET x = ? WHERE id = ? AND user_id = ?', [1, req.params.id, req.user.id]);",
        "db.query(`SELECT * FROM orders WHERE id = ${req.params.id} AND user_id = ${req.user.id}`);",
        "db.update(orders).set({ x: 1 }).where(and(eq(orders.id, req.params.id), eq(orders.userId, req.user.id)));",
        "db.delete(orders).where(and(\n  eq(orders.id, Number((await params).id)),\n  eq(\n    orders.userId,\n    String(String(req.user.id)),\n  ),\n));",
        "Order.update({ x: 1 }, { where: { id: req.params.id, userId: req.user.id } });",
    )
    PY_UNSCOPED = (
        'db.query(Order).filter(Order.id == order_id).update({"updated_by": current_user.id})',
        "db.execute(update(Order).where(Order.id == order_id).values(updated_by=current_user.id))",
        "Order.objects.filter(pk=order_id).update(updated_by=request.user)",
        'db.orders.update_one({"_id": order_id}, {"$set": {"by": current_user.id}})',
        'cur.execute("UPDATE orders SET updated_by = %s WHERE id = %s", (current_user.id, order_id))',
    )
    PY_SCOPED = (
        "db.query(Order).filter(Order.id == order_id, Order.user_id == current_user.id).update({'x': 1})",
        "db.execute(update(Order).where(Order.id == order_id, Order.user_id == current_user.id).values(x=1))",
        "Order.objects.for_user(request.user).filter(pk=order_id).update(x=1)",
        'db.orders.update_one({"_id": order_id, "owner": current_user.id}, {"$set": {"x": 1}})',
        'cur.execute("UPDATE orders SET x = %s WHERE id = %s AND user_id = %s", (1, order_id, current_user.id))',
        'cur.execute("SELECT * FROM orders WHERE id = :id AND user_id = :uid", {"id": order_id, "uid": current_user.id})',
        "get_object_or_404(Order, pk=order_id, user=request.user)",
    )

    def test_javascript(self):
        for scoped, statements in ((False, self.JS_UNSCOPED), (True, self.JS_SCOPED)):
            for code in statements:
                with self.subTest(scoped=scoped, code=code):
                    self.assertEqual([(True, scoped)], [(o.by_id, o.scoped) for o in js(f"await {code}").data_ops])

    def test_python(self):
        for scoped, statements in ((False, self.PY_UNSCOPED), (True, self.PY_SCOPED)):
            for code in statements:
                with self.subTest(scoped=scoped, code=code):
                    self.assertEqual([(True, scoped)], [(o.by_id, o.scoped) for o in py(f"x = {code}\n", id_params=["order_id"]).data_ops])
        self.assertEqual([False], [o.scoped for o in py("Order.objects.update(owner=request.user)\n").data_ops])


class DataAccessForms(unittest.TestCase):
    JS = {
        "knex": ["knex('orders').where({ id: req.params.id }).first()", "db('orders').where({ id: req.params.id }).del()", "trx('orders').where('id', req.params.id).update({ x: 1 })"],
        "mongodb": ["db.collection('orders').findOne({ _id: new ObjectId(req.params.id) })", "db.collection<Order>('orders').deleteOne({ _id: req.params.id })"],
        "kysely": ["db.selectFrom('orders').selectAll().where('id', '=', req.params.id).executeTakeFirst()", "db.deleteFrom('orders').where('id', '=', req.params.id).execute()"],
        "prisma": ["this.prisma.order.findUnique({ where: { id: req.params.id } })"],
        "sql": ["pool.query('SELECT * FROM orders WHERE id = $1', [req.params.id])", "pool.query(`SELECT * FROM orders WHERE id = ${req.params.id}`)"],
        "model": ["Order.findById(req.params.id)"], "repo": ["orderRepository.findOneBy({ id: req.params.id })"],
        "drizzle-query": ["db.query.orders.findFirst({ where: eq(orders.id, req.params.id) })"],
        "drizzle": ["db.select().from(orders).where(eq(orders.id, req.params.id))", "db.delete(orders).where(\n  eq(\n    orders.id,\n    req.params.id,\n  ),\n)",
                    "db.delete(orders).where(eq(orders.id, Number((await params).id)))", "db.delete(orders).where(eq(orders.id, parseInt(c.req.param('id'), 10)))",
                    "db.delete(orders).where(eq(orders.id, Number(req.nextUrl.searchParams.get('id'))))", "db.delete(orders).where(eq(orders.id, `o_${req.params.id}`))",
                    "db.delete(orders).where(inArray(orders.id, [String(Number(req.params.id))]))", "db.delete(orders).where(eq(orders.id, toId({ raw: req.params.id })))",
                    "db.delete(orders).where(and(\n  isNull(orders.deletedAt),\n  eq(orders.id, Number(String(req.params.id).trim())),\n))"],
        "supabase": ["supabase.from('orders').select().eq('id', req.params.id).single()"],
    }
    PY = {
        "mongo": ['db["orders"].find_one({"_id": ObjectId(oid)})', 'db.orders.find_one({"_id": ObjectId(oid)})', 'mongo.db.orders.delete_one({"_id": ObjectId(oid)})'],
        "sql": ['cur.execute("SELECT * FROM orders WHERE id = %s", (oid,))', 'db.session.execute(text("SELECT * FROM orders WHERE id = :id"), {"id": oid}).first()',
                'cur.execute(f"DELETE FROM orders WHERE id = {oid}")', 'await conn.fetchrow("SELECT * FROM orders WHERE id = $1", oid)',
                'cur.execute("SELECT * FROM orders WHERE id = %s" % oid)'],
        "fsa-query": ["Order.query.get(oid)", "models.Order.query.get(oid)"], "sa-get": ["db.session.get(models.Order, oid)", "db.get(Order, oid)"],
        "sa-query": ["db.session.query(models.Order).filter(models.Order.id == oid).first()"],
        "sa-select": ["session.execute(select(models.Order).where(models.Order.id == oid)).scalar_one()"],
        "django": ["models.Order.objects.get(pk=oid)"], "get404": ["get_object_or_404(models.Order, pk=oid)"],
        "orm-model": ["await models.Order.get(id=oid)"],
    }

    def test_every_form_is_a_read_or_write_by_id(self):
        for lang, forms, analyze, ids in (("js", self.JS, js, []), ("py", self.PY, py, ["oid"])):
            for kind, statements in forms.items():
                for code in statements:
                    with self.subTest(kind=kind, code=code):
                        ops = analyze(f"const x = await {code};" if lang == "js" else f"x = {code}\n", id_params=ids or ["id"]).data_ops
                        self.assertEqual(1, len(ops), ops)
                        self.assertTrue(ops[0].by_id, ops[0])
                        self.assertIn(ops[0].model.lower(), ("order", "orders"))

    def test_every_pattern_is_exercised(self):
        other = {"django-rel": "request.user.orders.get(pk=oid)", "ctor": "Order(**data)", "setattr": "setattr(order, key, value)", "dict-update": "order.__dict__.update(data)"}
        js_other = {"record": ["await new Order(req.body).save()"], "assign": ["Object.assign(order, req.body)"]}
        for patterns, forms, skeleton in ((signals._JS_PATTERNS, {**self.JS, **js_other}, lexer.skeleton_js), (signals._PY_PATTERNS, {**self.PY, **{k: [v] for k, v in other.items()}}, lexer.skeleton_py)):
            for kind, pattern in patterns:
                with self.subTest(kind=kind):
                    self.assertTrue(any(pattern.search(skeleton(code)) for code in forms[kind]))

    def test_a_query_held_in_a_variable(self):
        ops = py('q = "SELECT * FROM orders WHERE id = %s"\ncur.execute(q, (oid,))\n', id_params=["oid"]).data_ops
        self.assertEqual([("read", "orders", True)], [(o.op, o.model, o.by_id) for o in ops])

    def test_lookalikes_are_not_data_access(self):
        for code in ("const x = db('not a table');", "cache.collection('x');", "log.query('SELECT something nice');"):
            with self.subTest(code=code):
                self.assertFalse(any(o.by_id for o in js(code).data_ops))
        self.assertEqual([], py("executor.execute(job, (oid,))\nrunner.fetch('https://x')\n", id_params=["oid"]).data_ops)


class WholeBody(unittest.TestCase):
    """A write takes the raw body only when an object that the caller controls flows in, not when a field is read from it."""

    JS_RAW = (
        "User.create(req.body)", "User.create({ ...req.body })", "User.create(req.body as any)", "User.create(Object.assign({}, req.body))", "User.create(req.body || {})",
        "prisma.post.create({ data: req.body })", "prisma.post.create({ data: { ...req.body, authorId: req.user.id } })", "prisma.user.create({ data: req.body.user })",
        "prisma.user.upsert({ where: { id: 1 }, update: req.body, create: { a: 1 } })", "User.findByIdAndUpdate(req.params.id, req.body, { new: true })",
        "User.findByIdAndUpdate(req.params.id, { $set: req.body })", "User.updateOne({ _id: req.params.id }, req.body)", "User.update(req.body, { where: { id: req.params.id } })",
        "db.insert(users).values(req.body)", "db.update(users).set({ ...req.body }).where(eq(users.id, 1))", "knex('users').insert(req.body)", "knex('users').where({ id: 1 }).update(req.body)",
        "supabase.from('users').update(req.body).eq('id', 1)", "db.collection('users').insertOne(req.body)", "userRepository.save(req.body)")
    JS_FIELDS = (
        "User.create({ email: req.body.email })", "prisma.post.create({ data: { title: req.body.title, authorId: req.user.id } })", "User.findByIdAndUpdate(req.params.id, { $set: { name: req.body.name } })",
        "User.updateOne({ _id: req.body.id }, { name: 'x' })", "User.updateOne(req.body, { name: 'x' })", "prisma.user.update({ where: { id: req.body.id }, data: { name: 'x' } })",
        "db.insert(users).values({ email: req.body.email })", "User.create(pick(req.body, ['a']))", "User.create({ a: 1 }, { by: req.body.by })")
    PY_RAW = ("User(**request.json)", "User.objects.create(**request.data)", "db.query(User).filter(User.id == 1).update(request.json)", "User.objects.filter(pk=1).update(**request.POST)",
              "User.objects.update_or_create(id=1, defaults=request.data)", "User(**{**request.json, 'a': 1})", "db.users.insert_one(request.json)", "User(**request.json['user'])",
              "db.users.update_one({'_id': 1}, {'$set': request.json})", "User(**request.get_json(force=True))", "db.execute(insert(User).values(**request.json))")
    PY_FIELDS = ("User(name=request.json['name'])", "User.objects.create(title=request.data['title'])", "User.objects.update_or_create(id=1, defaults={'a': request.data['a']})",
                 "User(**serializer.validated_data)", "db.users.update_one({'_id': request.json['id']}, {'$set': {'a': 1}})", "db.execute(insert(User).values(name=request.json['name']))")

    def raw(self, analyze, code):
        return [op.raw_body for op in analyze(code).data_ops if op.op in ("create", "update")]

    def test_javascript(self):
        for want, statements in ((True, self.JS_RAW), (False, self.JS_FIELDS)):
            for code in statements:
                with self.subTest(want=want, code=code):
                    self.assertEqual([want], self.raw(js, f"await {code};"))

    def test_python(self):
        for want, statements in ((True, self.PY_RAW), (False, self.PY_FIELDS)):
            for code in statements:
                with self.subTest(want=want, code=code):
                    self.assertEqual(want, True in self.raw(py, f"x = {code}\n"))

    def test_through_variables(self):
        for code, want in (("const body = req.body;\nawait User.create(body);", True), ("const { password, ...rest } = req.body;\nawait User.create(rest);", True),
                           ("const data = await request.json();\nawait prisma.user.create({ data });", True), ("const { email, name } = req.body;\nawait User.create({ email, name });", False),
                           ("const email = req.body.email;\nawait User.create({ email });", False), ("const dto = schema.parse(req.body);\nawait User.create(dto);", False),
                           ("const data = pick(req.body, ['a']);\nawait prisma.user.create({ data });", False)):
            with self.subTest(code=code):
                self.assertEqual([want], self.raw(js, code))
        for code, want in (("data = request.get_json()\nx = User(**data)\n", True), ("data = request.json\nx = User(name=data['name'])\n", False),
                           ("data = {k: request.json[k] for k in ALLOWED}\nx = User(**data)\n", False)):
            with self.subTest(code=code):
                self.assertEqual(want, True in self.raw(py, code))

    def test_records_that_are_saved(self):
        for code, want in (("const u = new User(req.body);\nawait u.save();", [("create", "User", True)]), ("await new User({ name: req.body.name }).save();", [("create", "User", False)]),
                           ("const u = await User.findById(req.params.id);\nObject.assign(u, req.body);\nawait u.save();", [("read", "User", False), ("update", "User", True)]),
                           ("const u = await User.findById(req.params.id);\nObject.assign(u, { name: req.body.name });\nawait u.save();", [("read", "User", False), ("update", "User", False)]),
                           ("const d = new Date(req.body);\nthrow new Error(req.body);", []), ("Object.assign(options, req.body);", [])):
            with self.subTest(code=code):
                self.assertEqual(want, [(o.op, o.model, o.raw_body) for o in js(code).data_ops])


class OwnershipForms(unittest.TestCase):
    """A comparison of a record's owner with the caller, however the owner is read, when its result rejects the request."""

    def test_python(self):
        for check in ("if post['author_id'] != g.user['id']:", "if check and post['author_id'] != g.user['id']:", "if post.get('user_id') != current_user.id:",
                      "if row[\"owner_id\"] != request.user.id:", "if post.author_id != g.user['id']:"):
            with self.subTest(check=check):
                self.assertEqual([True], [h.enforced for h in py(f"post = load(id)\n{check}\n    abort(403)\n").ownership])
        for line in ("shown = post['author_id'] == g.user['id']\n", "if post['title'] != g.user['id']:\n    abort(403)\n", "log('post author_id != user')\n"):
            with self.subTest(line=line):
                self.assertEqual([], [h for h in py(line).ownership if h.enforced])

    def test_javascript(self):
        for check in ("if (!post.author.equals(req.user._id)) return res.status(403).end();", "if (post['user_id'] !== req.user.id) return res.sendStatus(403);",
                      "if (!order.userId.equals(req.user.id)) throw new ForbiddenError();"):
            with self.subTest(check=check):
                self.assertEqual([True], [h.enforced for h in js(f"const post = await load(id);\n{check}").ownership])
        for line in ("res.json({ mine: post.author.equals(req.user._id) });", "if (!post.title.equals(req.user.name)) return res.status(403).end();"):
            with self.subTest(line=line):
                self.assertEqual([], [h for h in js(line).ownership if h.enforced])


class Permissions(unittest.TestCase):
    def test_type_level_permit_check_not_resource_level(self):
        b = js("const ok = await permit.check(req.user.id, 'read', 'invoice');")
        self.assertEqual(1, len(b.permissions))
        self.assertFalse(b.permissions[0].resource_level)
        inst = js("const ok = await permit.check(req.user.id, 'read', `invoice:${req.params.id}`);")
        self.assertTrue(inst.permissions[0].resource_level)

    def test_can_function_with_id_param_is_resource_level(self):
        b = js("const allowed = await canAccessProject(req.user!, req.params.id);")
        self.assertTrue(b.permissions[0].resource_level)

    def test_ownership_compare(self):
        b = js(
            """
            const inv = await prisma.invoice.findUnique({ where: { id: req.params.id } });
            if (inv.userId !== req.user.id) return res.sendStatus(403);
            """
        )
        self.assertEqual(1, len(b.ownership))
        self.assertTrue(b.forbids)

    def test_self_only_check_is_ownership(self):
        b = js("if (req.user.id !== req.params.userId) return res.sendStatus(403);", id_params=["userId"])
        self.assertEqual(1, len(b.ownership))

    def test_role_check(self):
        b = js("if (req.user!.role !== 'admin') return res.status(403).end();")
        self.assertEqual(1, len(b.roles))
        self.assertEqual([], b.permissions)
        self.assertEqual([], b.ownership)

    def test_tenant_compare_with_identity_var_is_ownership(self):
        b = js(
            """
            const viewer = req.user;
            const inv = await prisma.invoice.findUnique({ where: { id: req.params.id } });
            if (viewer.orgId !== inv.orgId) return res.sendStatus(404);
            """
        )
        self.assertEqual(1, len(b.ownership))


class Python(unittest.TestCase):
    def test_sqlalchemy_get_unscoped(self):
        b = py("inv = db.get(Invoice, invoice_id)\n", id_params=["invoice_id"])
        op = b.data_ops[0]
        self.assertEqual(("read", "Invoice", True, False), (op.op, op.model, op.by_id, op.scoped))

    def test_sqlalchemy_filter_owner_scoped(self):
        b = py(
            "inv = db.query(Invoice).filter(Invoice.id == invoice_id, Invoice.owner_id == user.id).first()\n",
            id_params=["invoice_id"],
            identity_vars=["user"],
        )
        op = b.data_ops[0]
        self.assertEqual(("read", True, True), (op.op, op.by_id, op.scoped))

    def test_django_get_object_or_404(self):
        b = py("obj = get_object_or_404(Note, pk=pk)\n", id_params=["pk"])
        self.assertEqual(("read", "Note", True, False), (b.data_ops[0].op, b.data_ops[0].model, b.data_ops[0].by_id, b.data_ops[0].scoped))
        s = py("obj = get_object_or_404(Note, pk=pk, owner=request.user)\n", id_params=["pk"])
        self.assertTrue(s.data_ops[0].scoped)

    def test_django_all_is_unbounded_list(self):
        b = py("qs = Note.objects.all()\n")
        self.assertEqual(("list", True), (b.data_ops[0].op, b.data_ops[0].unbounded))

    def test_one_row_read_through_a_variable_is_not_a_list(self):
        for code in (
                "result = await session.execute(select(User).filter_by(email=email))\nrow = result.scalar_one_or_none()",
                "stmt = select(User).where(User.email == email)\nrow = (await session.execute(stmt)).scalar_one_or_none()",
                "stmt = select(User).where(User.email == email)\nresult = await session.execute(stmt)\nrow = result.scalars().first()",
                "query = (\n    select(User)\n    .filter_by(\n        email=email,\n    )\n)\nrow = await session.scalar(query)",
                "result = await session.execute(select(User).filter_by(id=user_id, org_id=org_id))\nreturn result",
                "stmt = select(User).filter_by(org_id=org_id, id=user_id)\nreturn await run(stmt)", "stmt = select(User).where(User.pk == user_id)\nreturn await run(stmt)",
                "q = session.query(User).filter_by(id=user_id)\nreturn run(q)"):
            with self.subTest(code=code):
                self.assertEqual(["read"], [o.op for o in analyze_body(code, "python", id_params=["email"], identity_vars=[], line_offset=0, config=Config()).data_ops])
        for code in (
                "result = await session.execute(select(User).filter_by(email=email))\nrows = result.scalars().all()",
                "stmt = select(User).where(User.email == email)\nrows = (await session.execute(stmt)).scalars().all()\nstmt = select(Other).filter_by(id=1)\nrow = (await session.execute(stmt)).scalar_one()",
                "stmt = select(User).where(User.email == email)\nrows = await run(stmt)\nstmt = select(Other).filter_by(id=1)\nrow = (await session.execute(stmt)).scalar_one()",
                "result = await session.execute(select(User))\nfor row in result:\n    print(row)\nother = x.scalar_one()", "stmt = select(User).filter_by(valid=1, paid=2)\nreturn await run(stmt)",
                "stmt = select(User).where(User.id.in_(ids))\nreturn await run(stmt)", "stmt = select(User).filter_by(group=f(id=1))\nreturn await run(stmt)",
                "result = await session.execute(select(User))\nfirst = result.scalars().first()\nrest = result.scalars().all()"):
            with self.subTest(code=code):
                self.assertIn("list", [o.op for o in analyze_body(code, "python", id_params=["email"], identity_vars=[], line_offset=0, config=Config()).data_ops])

    def test_values_from_a_verified_token_are_the_callers(self):
        for call, scoped in (("await tokens.validate_access(token)", True), ("verify_jwt_claims(bearer_token)", True), ("decode(authorization)", True),
                             ("tokens.describe(token)", False), ("tokens.validate_access(thing)", False), ("jwt.decode(token, options={'verify_signature': False})", False),
                             ("decode_unverified(token)", False)):
            with self.subTest(call=call):
                code = f"user_id, org_id = {call}\nrow = session.execute(select(User).filter_by(id=user_id)).scalar_one()"
                op = analyze_body(code, "python", id_params=["token", "thing"], identity_vars=[], line_offset=0, config=Config()).data_ops[0]
                self.assertEqual((scoped, not scoped), (op.scoped, op.by_id))

    def test_scalar_select_is_single_read(self):
        b = py("user = db.scalar(select(User).where(User.email == payload.email))\n", validated_vars=["payload"])
        self.assertEqual("read", b.data_ops[0].op)
        self.assertFalse(b.data_ops[0].unbounded)

    def test_slice_bounds_django_list(self):
        b = py("qs = (Contact.objects.filter(account__owner=request.user)\n    .order_by('name')[:200])\n")
        self.assertFalse(b.data_ops[0].unbounded)

    def test_fetched_object_is_not_request_input(self):
        b = py(
            "patient = db.scalar(select(Patient).where(Patient.mrn == result.mrn))\n"
            "provider = db.scalar(select(User).where(User.id == result.provider_id, User.org_id == patient.org_id))\n",
            validated_vars=["result"],
        )
        op = b.data_ops[1]
        self.assertFalse(op.tenant_from_request)
        self.assertTrue(op.scoped)

    def test_limit_applied_later_bounds_list(self):
        b = py(
            "stmt = select(Record).where(Record.org_id == user.org_id)\n"
            "stmt = stmt.order_by(Record.id).limit(limit)\n"
            "return list(db.scalars(stmt))\n",
            identity_vars=["user"],
        )
        self.assertFalse(b.data_ops[0].unbounded)

    def test_self_only_check_is_ownership(self):
        b = py("if token_auth.current_user().id != id:\n    abort(403)\nuser = db.get_or_404(User, id)\n", id_params=["id"])
        self.assertEqual(1, len(b.ownership))
        self.assertTrue(b.forbids)
        unrelated = py("if current_user.id != 1:\n    abort(403)\n", id_params=["user_id"])
        self.assertEqual([], unrelated.ownership)

    def test_flask_sqlalchemy_legacy_query_api(self):
        cases = [
            ("e = Expense.query.get_or_404(expense_id)\n", ("read", True, False, False)),
            ("e = Expense.query.get(expense_id)\n", ("read", True, False, False)),
            ("e = Expense.query.filter_by(id=expense_id).first_or_404()\n", ("read", True, False, False)),
            ("e = Expense.query.filter_by(id=expense_id, owner_id=current_user.id).first_or_404()\n", ("read", True, True, False)),
            ("rows = Expense.query.order_by(Expense.created_at.desc()).all()\n", ("list", False, False, True)),
            ("rows = Expense.query.filter_by(owner_id=current_user.id).all()\n", ("list", False, True, True)),
            ("page = Expense.query.filter_by(owner_id=current_user.id).paginate(per_page=20)\n", ("list", False, True, False)),
            ("Expense.query.filter_by(id=expense_id).delete()\n", ("delete", True, False, False)),
        ]
        for code, want in cases:
            with self.subTest(code=code):
                op = py(code, id_params=["expense_id"], identity_vars=["current_user"]).data_ops[0]
                self.assertEqual(("Expense",) + want, (op.model, op.op, op.by_id, op.scoped, op.unbounded))

    def test_flask_sqlalchemy_3_api(self):
        cases = [
            ("e = db.get_or_404(Expense, expense_id)\n", ("read", True, False, False)),
            ("e = db.first_or_404(db.select(Expense).filter_by(id=expense_id, owner_id=current_user.id))\n", ("read", True, True, False)),
            ("rows = db.session.execute(db.select(Expense)).scalars()\n", ("list", False, False, True)),
            ("page = db.paginate(db.select(Expense).filter_by(owner_id=current_user.id), max_per_page=50)\n", ("list", False, True, False)),
            ("page = db.paginate(\n    db.select(Expense).filter_by(owner_id=current_user.id),\n    max_per_page=50,\n)\n",
             ("list", False, True, False)),
            ("e = db.first_or_404(\n    db.select(Expense).filter_by(id=expense_id, owner_id=current_user.id)\n)\n",
             ("read", True, True, False)),
        ]
        for code, want in cases:
            with self.subTest(code=code):
                op = py(code, id_params=["expense_id"], identity_vars=["current_user"]).data_ops[0]
                self.assertEqual(("Expense",) + want, (op.model, op.op, op.by_id, op.scoped, op.unbounded))

    def test_statement_built_then_paginated_is_bounded(self):
        bounded = py(
            "stmt = db.select(Expense).filter_by(team_id=team_id)\n"
            "if month:\n    stmt = stmt.filter(Expense.incurred_on >= start)\n"
            "page = db.paginate(stmt.order_by(Expense.id), max_per_page=200)\n",
        )
        self.assertFalse(bounded.data_ops[0].unbounded)
        unbounded = py(
            "stmt = db.select(Expense).filter_by(team_id=team_id)\n"
            "rows = db.session.execute(stmt).scalars().all()\n",
        )
        self.assertTrue(unbounded.data_ops[0].unbounded)

    def test_multiline_strings_do_not_hide_what_follows(self):
        tq, sq = '"' * 3, "'" * 3
        texts = [f"{tq}src/* are\n skipped{tq}", f"{tq}SELECT 1\n -- 1) match{tq}", f"{tq}a\n ` b{tq}", f"{sq}it's\n a (trap{sq}",
                 f"{tq}// {{\n{tq}", "7 // 2"]
        for text in texts:
            with self.subTest(text=text):
                b = py(f"x = wrap({text})\ndb.query(User).filter(User.id == user_id).delete()\n", id_params=["user_id"])
                self.assertEqual([("delete", "User", True)], [(o.op, o.model, o.by_id) for o in b.data_ops])

    def test_python_mass_assignment(self):
        raw = py("user = User(**request.json)\n")
        self.assertTrue(raw.data_ops[0].raw_body)
        validated = py("p = Patient(**payload.model_dump())\n", validated_vars=["payload"])
        self.assertTrue(all(not o.raw_body for o in validated.data_ops))

    def test_setattr_loop_raw(self):
        b = py(
            "data = request.get_json()\nfor k, v in data.items():\n    setattr(user, k, v)\n",
        )
        self.assertTrue(any(o.raw_body for o in b.data_ops))

    def test_allowlisted_setattr_not_raw(self):
        b = py(
            "for k in ('name', 'email'):\n    if k in payload:\n        setattr(user, k, payload[k])\n",
            validated_vars=["payload"],
        )
        self.assertFalse(any(o.raw_body for o in b.data_ops))


class Capabilities(unittest.TestCase):
    def test_capability_vocabulary(self):
        b = js(
            """
            await stripe.refunds.create({ payment_intent: id });
            execSync(cmd);
            await fetch(url);
            await prisma.invoice.delete({ where: { id } });
            """
        )
        for cap in ("payments", "code-execution", "untrusted-input", "destructive", "writes-data"):
            self.assertIn(cap, b.capabilities)

    def test_credentials(self):
        b = js("const c = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);")
        self.assertEqual(["SUPABASE_SERVICE_ROLE_KEY"], [h.text for h in b.credentials])

    def test_credential_vars(self):
        b = js("await supabaseAdmin.from('users').select('*');", credential_vars={"supabaseAdmin": "SUPABASE_SERVICE_ROLE_KEY"})
        self.assertEqual(["SUPABASE_SERVICE_ROLE_KEY"], [h.text for h in b.credentials])

    def test_destructive_sql_is_destructive(self):
        for sql in ("TRUNCATE TABLE users", "DROP TABLE logs", "DELETE FROM logs", "drop table logs"):
            with self.subTest(sql=sql):
                self.assertIn("destructive", py(f'cur.execute("{sql}")\n').capabilities)
                self.assertIn("destructive", js(f"await pool.query(`{sql}`);").capabilities)
        self.assertNotIn("destructive", js("console.log(dropTableName);").capabilities)

    def test_only_a_real_exec_runs_code(self):
        for code in ("/a(b)/.exec(q);", "pattern.exec(q);", "await Doc.find().exec();", "const m = re.exec(text);"):
            with self.subTest(code=code):
                self.assertNotIn("code-execution", js(code).capabilities)
        for code in ("execSync(cmd);", "child_process.exec(cmd);", "cp.exec(cmd);", "exec(cmd);", "await ssh.exec(cmd);", "container.exec({ Cmd });"):
            with self.subTest(code=code):
                self.assertIn("code-execution", js(code).capabilities)
        self.assertNotIn("code-execution", py("m = pattern.exec(q)\n").capabilities)
        for code in ("exec(code)\n", "os.system(cmd)\n", "subprocess.run(cmd)\n"):
            self.assertIn("code-execution", py(code).capabilities)

    def test_mentioning_approval_is_not_approval(self):
        for code in ('log.info("confirm(%s)", order_id)\n', 'log.info("needs_approval: %s", order_id)\n', "order.confirm(order_id)\n", "x = 'please request approval'\n"):
            with self.subTest(code=code):
                self.assertFalse(py(code).approval)
        for code in ("await ctx.elicit('Delete?')\n", "interrupt({'q': 1})\n", "request_approval(order)\n"):
            with self.subTest(code=code):
                self.assertTrue(py(code).approval)
        self.assertFalse(js("await order.confirm();").approval)
        self.assertTrue(js("const ok = await server.elicitInput({ message });").approval)

    def test_approval_vocabulary(self):
        self.assertTrue(js("const ok = await requireUserApproval(server, 'void');").approval)
        self.assertTrue(js("await server.server.elicitInput({ message: 'ok?' });").approval)
        self.assertFalse(js("await doThing();").approval)


class ExecFromInput(unittest.TestCase):
    def test_python_text_of_input(self):
        self.assertTrue(py("rows = db.execute(text(query)).all()\n", request_vars=["query"]).exec_from_input)

    def test_python_fstring_sql(self):
        b = py('cur.execute(f"SELECT * FROM t WHERE name = \'{name}\'")\n', request_vars=["name"])
        self.assertTrue(b.exec_from_input)

    def test_python_parameterized_query_is_not_exec(self):
        b = py("db.execute(select(Record).where(Record.id == record_id))\n", id_params=["record_id"])
        self.assertEqual([], b.exec_from_input)
        b = py('cur.execute("SELECT * FROM t WHERE id = %s", (record_id,))\n', id_params=["record_id"])
        self.assertEqual([], b.exec_from_input)

    def test_js_template_shell_command(self):
        b = js('exec(`psql -c "${query}"`, cb);', request_vars=["query"], id_params=[])
        self.assertEqual(1, b.exec_from_input[0].line)

    def test_js_tagged_sql_template_is_parameterized(self):
        self.assertEqual([], js("await sql`select * from t where id = ${id}`;").exec_from_input)
        self.assertEqual([], js("await prisma.$queryRaw`select * from t where id = ${id}`;").exec_from_input)

    def test_js_unsafe_raw_query(self):
        self.assertTrue(js("await prisma.$queryRawUnsafe(q);", request_vars=["q"]).exec_from_input)

    def test_constant_command_is_not_exec_from_input(self):
        self.assertEqual([], js("exec('ls -la', cb);", id_params=[]).exec_from_input)


class AuthenticationInTheHandler(unittest.TestCase):
    """Looking a caller up is not a check: the handler has to reject when there is none."""

    ENFORCED_JS = (
        "const s = await auth(); if (!s) return new Response(null, { status: 401 });",
        "const s = await auth();\nif (!s?.user) redirect('/login');",
        "const session = await getServerSession(req, res, opts);\nif (!session) { return res.status(401).end(); }",
        "const { userId } = await auth();\nif (userId === null) throw new Error('no');",
        "const { data: { user } } = await supabase.auth.getUser();\nif (!user) return NextResponse.json({}, { status: 401 });",
        "const { user } = await validateRequest();\nif (!user) throw redirect('/login');",
        "const session = await getSession(req);\nif (session) {\n  return res.json({});\n}\nreturn res.status(401).end();",
        "if (!req.user) return res.sendStatus(401);",
        "if (!req.session.userId) return next(new Error('x'));",
        "if (!req.isAuthenticated()) return res.redirect('/login');",
        "const user = await requireUser(req);", "await requireAuth(req);", "const p = jwt.verify(token, key);", "await jwtVerify(token, key);",
        "const payload = verifyToken(req.headers.authorization);", "await auth.protect();", "await auth().protect();",
        "const token = await getToken({ req });\nif (!token) return res.status(401).end();",
    )
    OPEN_JS = (
        "const user = await userService.getUser(req.params.id); if (!user) return res.sendStatus(404);",
        "const { error } = validateUser(req.body); if (error) return res.status(400).end();",
        "validateRequest(req.body);", "const session = await getSession(req);\nconsole.log(session);",
        "console.log('TODO: requireAuth() before shipping');", "const session = await auth();\nlog(session?.user?.email);",
        "res.json({ signedIn: req.isAuthenticated() });", "const token = getToken(req.body.name);",
        "try { jwt.verify(token, key); } catch (e) {}\nres.json({});", "if (!req.user) return next();",
        "if (req.user) { track(req.user.id); }\nres.json({});", "const user = session ? session.user : null;",
    )
    ENFORCED_PY = (
        "if not current_user.is_authenticated:\n    abort(401)", "if not g.user:\n    return redirect(url_for('auth.login'))",
        "if current_user is None:\n    raise HTTPException(status_code=401)", "verify_jwt_in_request()",
        "payload = jwt.decode(token, KEY, algorithms=['HS256'])", "if 'user_id' not in session:\n    return jsonify({}), 401",
        "user = get_current_user(request)\nif not user:\n    raise Unauthorized()",
        "if not (\n    request.user.is_authenticated\n):\n    return HttpResponse(status=401)",
    )
    OPEN_PY = (
        "return jsonify({'viewer': current_user.name if current_user.is_authenticated else 'anon'})",
        "if current_user.is_authenticated:\n    current_user.last_seen = now()\n    db.session.commit()",
        "page = 'call get_current_user() first; if not current_user: abort(401)'", "user = get_user(user_id)\nif not user:\n    abort(404)",
    )

    def test_javascript(self):
        for code in self.ENFORCED_JS:
            with self.subTest(enforced=code):
                self.assertTrue(js(code).authn)
        for code in self.OPEN_JS:
            with self.subTest(open=code):
                self.assertEqual([], js(code).authn)

    def test_python(self):
        for code in self.ENFORCED_PY:
            with self.subTest(enforced=code):
                self.assertTrue(py(code + "\nreturn 1\n").authn)
        tq = '"' * 3
        for code in self.OPEN_PY + (f"html = {tq}<p>call get_current_user()\nif user.role == 'admin'</p>{tq}",):
            with self.subTest(open=code):
                body = py(code + "\nreturn 1\n")
                self.assertEqual(([], []), (body.authn, body.roles))

    def test_the_innermost_try_around_a_check_decides(self):
        check, ignored, refused = "jwt.verify(token, key);", "catch (e) { log(e); }", "catch (e) { return res.sendStatus(401); }"
        for code, enforced in (
            (f"try {{ {check} }} {refused}", True),
            (f"try {{ {check} }} {ignored}", False),
            (f"try {{ try {{ {check} }} {ignored} }} {refused}", False),
            (f"try {{ try {{ {check} }} {refused} }} {ignored}", True),
            (f"try {{ try {{ warm(); }} {ignored} {check} }} {refused}", True),
            (f"try {{ try {{ warm(); }} {refused} {check} }} {ignored}", False),
            (f"try {{ warm(); }} {ignored}\n{check}\ntry {{ warm(); }} {ignored}", True),
        ):
            with self.subTest(code=code):
                self.assertEqual(enforced, bool(js(code + "\nres.json({});").authn))

    def test_try_blocks_are_located_once_for_all_checks(self):
        def lookups(count):
            code = "try { await checkAccess(req.user.id, req.params.id); } catch (e) { return res.sendStatus(403); }\n" * count
            with mock.patch.object(lexer, "find_matching", wraps=lexer.find_matching) as find:
                js(code)
            return find.call_count

        self.assertLess(lookups(80), 3 * lookups(40))

    def test_role_checks_in_strings_do_not_count(self):
        self.assertEqual([], js("""console.log("user.role === 'admin' is not checked here");""").roles)
        self.assertTrue(js("if (user.role === 'admin') return 1;").roles)
        self.assertTrue(py("if user['role'] == 'admin':\n    pass").roles)


class Enforcement(unittest.TestCase):
    """An ownership or permission result only counts when the request can be rejected because of it."""

    def test_results_that_are_only_shown_or_logged(self):
        for code in ("res.json({ ...order, canEdit: order.userId === req.user.id });",
                     "const canEdit = can(req.user, 'edit', order); res.json({ order, canEdit });",
                     "logger.info('own: ' + (order.userId === req.user.id));", "if (URL.canParse(req.params.id)) { go(); }",
                     "const mine = order.userId === req.user.id;\nres.json({ mine });"):
            with self.subTest(code=code):
                level, _ = summarize_authz(js("const order = await prisma.order.findUnique({ where: { id: req.params.id } });\n" + code), "none")
                self.assertEqual("none", level)

    def test_results_that_reject(self):
        for code in ("if (order.userId !== req.user.id) return res.sendStatus(403);",
                     "if (\n  order.userId !== req.user.id &&\n  !req.user.isAdmin\n) {\n  return res.status(403).end();\n}",
                     "return order.userId === req.user.id ? res.json(order) : res.sendStatus(403);",
                     "if (!(await can(req.user, 'edit', order))) return res.status(403).end();",
                     "const ok = await permit.check(req.user.id, 'edit', { type: 'order', key: order.id });\nif (!ok) return res.status(404).end();",
                     "await assertCanEdit(req.user, order);", "authorize(req.user, 'edit', order);"):
            with self.subTest(code=code):
                level, _ = summarize_authz(js("const order = await prisma.order.findUnique({ where: { id: req.params.id } });\n" + code), "none")
                self.assertEqual("resource", level)
        for code in ("if order.user_id != current_user.id:\n    abort(403)", "if (\n    order.user_id != current_user.id\n):\n    raise PermissionDenied()",
                     "is_owner = order.user_id == current_user.id\nif not is_owner:\n    abort(404)", "self.check_object_permissions(request, order)",
                     "if not has_permission(current_user, order):\n    abort(403)"):
            with self.subTest(code=code):
                level, _ = summarize_authz(py("order = Order.query.get(order_id)\n" + code, id_params=["order_id"]), "none")
                self.assertEqual("resource", level)


class Names(unittest.TestCase):
    def test_classify_names(self):
        self.assertEqual("enforced", classify_names(["requireAuth"], Config())[0])
        self.assertEqual("public", classify_names(["optionalAuth"], Config())[0])
        authn, authz, _ = classify_names(["requireRole('admin')"], Config())
        self.assertEqual(("enforced", "role"), (authn, authz))
        self.assertEqual("none", classify_names(["express.json()", "cors()"], Config())[0])
        self.assertEqual("enforced", classify_names(["gatekeeper"], Config(auth_middleware=["gatekeeper"]))[0])
        self.assertEqual("permission", classify_names(["assertTenantAccess"], Config(authz_functions=["assertTenantAccess"]))[1])

    def test_enforcing_names(self):
        for name in ("requireAuth", "require_auth", "requiresAuth()", "isAuthenticated", "ensureAuthenticated", "ensureLoggedIn()", "isLoggedIn",
                     "login_required", "loginRequired", "authenticate", "authenticateToken", "authenticate('jwt')", "checkJwt", "jwtCheck",
                     "verifyToken", "validateToken", "validateJWT", "validateApiKey", "verify_api_key", "verify_lab_api_key", "token_required",
                     "jwt_required()", "jwtAuth", "bearerAuth", "apiKeyAuth", "basicAuth", "authMiddleware", "withAuth(…)", "auth", "protect",
                     "protected", "AuthGuard('jwt')", "JwtAuthGuard", "expressjwt({ secret })", "passport.authenticate('jwt', { session: false })",
                     "auth.required", "requireSession", "requireUser", "internalServiceAuth", "requireBearerAuth({ verifier })", "requireSignIn",
                     "withAuthHandler(…)", "authenticatedHandler(…)", "protectedProcedure", "authedProcedure"):
            with self.subTest(name=name):
                self.assertEqual(("enforced", "none"), classify_names([name], Config())[:2])
        for name in ("get_current_user", "get_current_active_user", "current_user", "oauth2_scheme", "HTTPBearer()", "fastapi_users.current_user()"):
            with self.subTest(name=name):
                self.assertEqual("enforced", classify_names([name], Config(), "python")[0])

    def test_authorization_names(self):
        for name in ("requireRole('admin')", "hasRole('x')", "roles_required('admin')", "Roles('admin')", "RolesGuard", "isAdmin", "adminOnly",
                     "require_admin", "admin_required", "AdminGuard", "requireSuperuser", "IsAdminUser", "admin", "staff_member_required"):
            with self.subTest(name=name):
                self.assertEqual(("enforced", "role"), classify_names([name], Config())[:2])
        for name in ("can('read', 'Post')", "canEdit", "can_edit_post", "authorize('invoice:read')", "requirePermission('x')", "permission_required('x')",
                     "PermissionsGuard", "PoliciesGuard", "checkPolicies", "enforce('posts')", "enforcePolicy", "checkAccess", "requireScope('x')",
                     "requireMembership", "requireOrgMembership", "requireOrgRole('owner')", "ensureTenant", "require_org_member", "requireOwnership"):
            with self.subTest(name=name):
                self.assertEqual(("enforced", "permission"), classify_names([name], Config())[:2])

    def test_names_that_only_contain_the_words(self):
        for name in ("enforceHttps", "enforce.HTTPS()", "canonicalHost('x')", "tenantFromHost", "loadTenant", "currentUser", "authRateLimit",
                     "authLimiter", "xssProtection()", "csrfProtection", "csrf_protect", "authRoutes(db)", "authRouter", "authController", "cancel_token",
                     "get_auth_service", "get_tenant_id_from_header", "tenant_header", "get_policy_settings", "get_admin_repo", "get_session",
                     "sessionMiddleware", "session({ secret })", "clerkMiddleware()", "redirectIfAuthenticated", "validateUser", "validateRequest",
                     "validateBody(schema)", "userService", "authorsLoader", "cacheControl", "scanner", "tokenizer"):
            with self.subTest(name=name):
                self.assertEqual(("none", "none"), classify_names([name], Config())[:2])

    def test_names_that_opt_out(self):
        for name in ("optionalAuth", "auth.optional", "maybeUser", "noAuthRequired", "withoutAuth(…)", "skipAuth", "AllowAny", "publicRoute",
                     "get_current_user_optional", "get_current_user_or_none", "attachUser", "unauthenticated", "unauthedProcedure"):
            with self.subTest(name=name):
                self.assertEqual(("public", "none"), classify_names([name], Config())[:2])

    def test_options_that_turn_the_check_off(self):
        cases = {
            "jwt_required(optional=True)": "jwt_required()", "auth.login_required(optional=True)": "auth.login_required()",
            "HTTPBearer(auto_error=False)": "HTTPBearer()", "OAuth2PasswordBearer(tokenUrl='t', auto_error=False)": "OAuth2PasswordBearer(tokenUrl='t')",
            "expressjwt({ secret, credentialsRequired: false })": "expressjwt({ secret })", "auth({ authRequired: false })": "auth({ authRequired: true })",
            "passport.authenticate(['jwt', 'anonymous'])": "passport.authenticate(['jwt'])", "withMcpAuth(handler, verify, { required: false })": "withAuth(handler)",
        }
        for off, on in cases.items():
            with self.subTest(label=off):
                self.assertEqual("public", classify_names([off], Config(), "python")[0])
                self.assertEqual("enforced", classify_names([on], Config(), "python")[0])
        self.assertEqual("unknown", classify_names(["expressjwt({ secret }).unless({ path: ['/login'] })"], Config())[0])

    def test_authorize_is_not_authn(self):
        authn, authz, _ = classify_names(["authorize('invoice:read')"], Config())
        self.assertEqual("permission", authz)


def rejecting_roles(code, **kw):
    return [h.enforced for h in js(code, **kw).roles]


class RoleMembership(unittest.TestCase):
    """`roles.includes(req.user.role)`: a role passed to a membership test, when it is the caller's."""

    def test_the_callers_role(self):
        for test in ("!roles.includes(req.user.role)", "!['admin', 'staff'].includes(req.user?.role)", "!ALLOWED.has(session.user.role)", "roles.indexOf(req.user.role) === -1",
                     "!roles.includes(req.userRole)", "!roles.includes(user.role)"):
            with self.subTest(test=test):
                self.assertEqual([True], rejecting_roles(f"if ({test}) return res.status(403).end();"))
        for before, role in (("const { role } = req.user;", "role"), ("const userRole = req.user.role;", "userRole"), ("const me = await getCurrentUser();", "me.role"),
                             ("const m = await prisma.member.findFirst({\n  where: { userId: req.user.id },\n});", "m.role"), ("const { role } = await db.member.findFirst({ where: { userId: session.user.id } });", "role")):
            with self.subTest(before=before):
                self.assertEqual([True], rejecting_roles(f"{before}\nif (!['admin'].includes({role})) return res.status(403).end();"))
        self.assertEqual([True], rejecting_roles("const ok = ['admin'].includes(req.user.role);\nif (!ok) return res.status(403).end();"))
        self.assertEqual([False], rejecting_roles("res.json({ admin: ['admin'].includes(req.user.role) });"))

    def test_a_role_that_is_not_the_callers(self):
        for code in ("if (!['user', 'assistant'].includes(msg.role)) return res.status(400).end();", "if (!ROLES.includes(req.body.role)) return res.status(400).end();",
                     "const { role } = req.body;\nif (!ROLES.includes(role)) return res.status(400).end();", "for (const m of messages) { if (!['user'].includes(m.role)) throw new Error('x'); }",
                     "const user = await prisma.user.findUnique({ where: { id: req.params.id } });\nif (['owner'].includes(user.role)) return res.status(403).end();",
                     "if (!labels.includes(role)) return res.status(400).end();"):
            with self.subTest(code=code):
                self.assertEqual([], rejecting_roles(code))

    def test_a_branch_for_a_role_guards_what_is_in_it(self):
        body = js("if (['admin'].includes(req.user.role)) {\n  await prisma.note.delete({ where: { id: req.params.id } });\n}")
        self.assertEqual([True], [op.guarded for op in body.data_ops])


class TenantChecks(unittest.TestCase):
    """The caller's own tenant compared with the one that the request names."""

    def test_python(self):
        for name in ("user", "current_user"):
            for check in ("org_id != {}.org_id", "{}.org_id != org_id", "str({}.org_id) != str(org_id)", "{} is None or {}.org_id != org_id", "org_id not in {}.org_ids", "org_id not in {}.organizations"):
                with self.subTest(name=name, check=check):
                    code = f"if {check.replace('{}', name)}:\n    raise HTTPException(403)\n"
                    self.assertEqual([True], [h.enforced for h in py(code, id_params=["org_id"], identity_vars=[name]).ownership])
            for check in ("{}.org_id is None", "{}.org_id == settings.ADMIN_ORG", "{}.org_id != ADMIN_ORG", "org_id not in ALLOWED_ORGS", "org_id not in request.json['org_ids']", "'x' in {}.org_ids"):
                with self.subTest(name=name, check=check):
                    code = f"if {check.replace('{}', name)}:\n    raise HTTPException(403)\n"
                    self.assertEqual([], py(code, id_params=["org_id"], identity_vars=[name]).ownership)

    def test_javascript(self):
        params = "const { orgId } = await params;\n"
        for before in ("const user = await requireUser();\n", "const { user } = await requireSession();\n"):
            for check in ("user.orgId !== orgId", "orgId !== user.orgId", "user.orgId.toString() !== orgId", "!user.orgIds.includes(orgId)", "!user.tenants?.has(orgId)", "user.orgIds.indexOf(orgId) === -1"):
                with self.subTest(before=before, check=check):
                    body = js(f"{before}{params}if ({check}) return new Response(null, {{ status: 403 }});", id_params=["orgId"])
                    self.assertEqual([True], [h.enforced for h in body.ownership])
        self.assertEqual([True], [h.enforced for h in js("if (!req.user.orgIds.includes(req.params.orgId)) return res.status(403).end();").ownership])
        for check in ("!ALLOWED_ORGS.includes(orgId)", "!req.body.orgIds.includes(orgId)", "user.orgId === null", "user.orgId !== ADMIN_ORG", "!user.orgIds.includes('acme')", "user.name !== orgId",
                      "!user.tags.includes(orgId)"):
            with self.subTest(check=check):
                body = js(f"const user = await requireUser();\n{params}if ({check}) return new Response(null, {{ status: 403 }});", id_params=["orgId"])
                self.assertEqual([], body.ownership)
        shown = js("const user = await requireUser();\nreturn Response.json({ mine: user.orgIds.includes(orgId) });", id_params=["orgId"])
        self.assertEqual([], [h for h in shown.ownership if h.enforced])

    def test_an_owner_comparison_kept_in_a_constant(self):
        note = "const note = await prisma.note.findUnique({ where: { id: req.params.id } });\n"
        for test in ("const allowed = note.userId === req.user.id;", "const allowed =\n  note.userId === req.user.id || req.user.isAdmin;", "const isAuthor = note.authorId === req.user.id;"):
            with self.subTest(test=test):
                self.assertEqual("resource", summarize_authz(js(f"{note}{test}\nif (!{test.split()[1]}) return res.status(403).end();"), "none")[0])
        self.assertEqual("none", summarize_authz(js(note + "const allowed = note.userId === req.user.id;\nres.json({ allowed });"), "none")[0])


class CredentialHeaders(unittest.TestCase):
    """A handler that compares a credential with a secret, or looks one up, and answers 401."""

    NO = " return new Response('Unauthorized', { status: 401 });"

    def test_checks(self):
        for code in ("const h = request.headers.get('authorization');\nif (h !== `Bearer ${process.env.CRON_SECRET}`)", "if (req.headers['x-api-key'] !== process.env.API_KEY)",
                     "const { authorization } = req.headers;\nconst token = authorization.split(' ')[1];\nif (token !== SECRET)", "const key = req.headers['x-api-key'];\nif (!key || !KEYS.has(key))",
                     "const key = req.headers['x-api-key'];\nif (!timingSafeEqual(Buffer.from(key), Buffer.from(SECRET)))", "const ok = req.headers['x-api-key'] === API_KEY;\nif (!ok)",
                     "const key = req.headers['x-api-key'];\nconst row = await prisma.apiKey.findUnique({ where: { key } });\nif (!row)", "if (req.query.secret !== process.env.REVALIDATE_SECRET)",
                     "const sid = req.cookies.sid;\nconst found = await sessions.load(sid);\nif (!found)"):
            with self.subTest(code=code):
                self.assertTrue(js(code + self.NO).authn)
        self.assertTrue(js("if (req.headers.get('authorization') === `Bearer ${KEY}`) {\n  return run();\n}\n" + self.NO).authn)

    def test_what_is_not_a_check(self):
        for code in ("const key = req.headers['x-api-key'];\nif (!key)" + self.NO, "const h = req.headers.authorization;\nif (!h || !h.startsWith('Bearer '))" + self.NO,
                     "const [scheme] = req.headers.authorization.split(' ');\nif (scheme !== 'Bearer')" + self.NO, "const upstream = await proxy(req.body);\nif (upstream.status === 401)" + self.NO,
                     "if (req.headers['x-csrf-token'] !== req.cookies.csrf)" + self.NO, "if (req.headers['x-api-key'] !== process.env.API_KEY) console.log('odd key');",
                     "const r = await fetch(URL, { headers: { authorization: req.headers.authorization } });\nif (!r.ok)" + self.NO,
                     "if (req.cookies.lang !== 'en') return res.redirect('/en');", "const t = await themes.load(req.cookies.theme);\nif (!t) return res.json({});", "if (req.headers['content-type'] !== 'application/json')" + self.NO,
                     "const ok = await checkCaptcha(req.body.token);\nif (!ok)" + self.NO,
                     # The caller sends both sides.
                     "if (req.headers['x-api-key'] !== req.query.key)" + self.NO, "const key = req.headers['x-api-key'];\nif (key !== req.body.apiKey)" + self.NO,
                     "if (req.headers.authorization !== req.cookies.token)" + self.NO):
            with self.subTest(code=code):
                self.assertEqual([], js(code).authn)


class LettingTheCallerThrough(unittest.TestCase):
    def test_a_branch_that_carries_on_rejects_nothing(self):
        for code in ("if (!session) {\n  c.set('user', null);\n  return next();\n}", "if (!session) {\n  c.set('user', null);\n  await next();\n  return;\n}",
                     "if (!req.user) { req.user = { role: 'guest' }; return next(); }", "if (!req.user) { res.locals.user = null; return next(); }",
                     "try { req.user = jwt.verify(token, KEY); } catch (e) { return next(); }", "if (!req.user) { log('unauthenticated'); next(); return; }"):
            with self.subTest(code=code):
                self.assertEqual([], js(code + "\nnext();").authn)

    def test_a_branch_that_also_refuses(self):
        for code in ("if (!session) {\n  if (isPublic(req)) return next();\n  return res.status(401).end();\n}", "if (!req.user) { return next(new Error('no')); }",
                     "try { req.user = jwt.verify(token, KEY); } catch (e) { if (open) return next(); return res.sendStatus(401); }"):
            with self.subTest(code=code):
                self.assertTrue(js(code + "\nnext();").authn)

    def test_ternaries(self):
        for code in ("(req.user ? next() : res.sendStatus(401))", "{ req.session.user ? next() : res.status(401).end(); }", "{ return req.isAuthenticated() ? next() : res.redirect('/login'); }",
                     "{ !req.user ? res.sendStatus(401) : next(); }"):
            with self.subTest(code=code):
                self.assertTrue(js(code).authn)
        for code in ("(req.user ? next() : next())", "(req.query.a ? next() : res.sendStatus(400))", "{ const n = req.user ? 1 : 2; next(); }", "(req.user ? res.sendStatus(409) : next())"):
            with self.subTest(code=code):
                self.assertEqual([], js(code).authn)


class RecordsCalledSession(unittest.TestCase):
    def test_a_record_found_by_a_request_value_is_not_a_login(self):
        for value in ("await prisma.chatSession.findUnique({ where: { id: req.params.id } })", "await stripe.checkout.sessions.retrieve(req.body.sid)", "await getSession(req.params.id)", "await load(id)"):
            with self.subTest(value=value):
                self.assertEqual([], js(f"const session = {value};\nif (!session) return res.status(404).end();").authn)

    def test_logins(self):
        for value in ("await getIronSession(req, res)", "await loadSession(req)", "await auth()", "await prisma.session.findUnique({ where: { token: req.cookies.sid } })", "(await cookies()).get('session')"):
            with self.subTest(value=value):
                self.assertTrue(js(f"const session = {value};\nif (!session) return res.status(401).end();").authn)
        self.assertTrue(js("if (!session) return res.status(401).end();").authn)


class OtherTokens(unittest.TestCase):
    def test_captcha_checks_are_not_authentication(self):
        for name in ("verifyCaptchaToken", "verifyTurnstileToken", "verifyRecaptchaToken", "verify_hcaptcha_token", "validateReCaptchaToken"):
            with self.subTest(name=name):
                self.assertEqual("none", classify_names([name], Config())[0])
        for name in ("verifyResetToken", "verifyInviteToken", "verifyEmailToken", "verifyToken"):
            with self.subTest(name=name):
                self.assertEqual("enforced", classify_names([name], Config())[0])




class ChatRolesAreNotRoleChecks(unittest.TestCase):
    """A chat message's `role` is not who the caller is."""

    def test_chat_role(self):
        body = py('''
            def still_asking(user, last_msg, reply_id):
                if last_msg.role != "assistant" or last_msg.id != reply_id:
                    raise HTTPException(status_code=409)
        ''')
        self.assertEqual([], body.roles)

    def test_user_role(self):
        body = py('''
            def admin_only(user):
                if user.role != "admin":
                    raise HTTPException(status_code=403)
        ''')
        self.assertEqual(1, len(body.roles))

    def test_user_roles_named_like_chat_roles(self):
        """`developer` and `system` are also user roles: a test on the caller still counts."""
        cases = [
            (js, 'async function GET() { const session = await auth(); '
                 'if (session.user.role !== "developer") return new Response(null, { status: 403 }); }', 1),
            (js, 'async function GET() { const session = await auth(); '
                 'if (session.user.role !== "admin" && session.user.role !== "system") return new Response(null, { status: 403 }); }', 2),
            (py, 'def f(user):\n    if user.role != "developer":\n        raise HTTPException(status_code=403)\n', 1),
            (py, 'def f(user):\n    if user.role != "admin" and user.role != "system":\n        raise HTTPException(status_code=403)\n', 2),
        ]
        for parse, code, count in cases:
            with self.subTest(code=code):
                self.assertEqual(count, len(parse(code).roles))

    def test_users_under_other_names(self):
        """"system" and "developer" are chat roles only on something that looks like a message."""
        for parse, code, count in (
                (js, 'async function GET() { const dbUser = await prisma.user.findUnique({ where: { id: session.user.id } }); '
                     'if (dbUser.role !== "developer") return new Response("no", { status: 403 }); }', 1),
                (py, 'def f(db_user):\n    if db_user.role != "system":\n        raise HTTPException(status_code=403)\n', 1),
                (js, 'function f(lastMessage) { if (lastMessage.role === "developer") return 1; }', 0),
                (js, 'function f(employee) { if (employee.role === "assistant") return 1; }', 0)):
            with self.subTest(code=code):
                self.assertEqual(count, len(parse(code).roles))

    def test_only_the_matched_comparison_counts(self):
        """A chat role later on the line does not hide a check on the caller before it."""
        body = py('''
            def f(user, last_msg):
                if user.role != "admin" or last_msg.role == "tool":
                    raise HTTPException(status_code=403)
        ''')
        self.assertEqual(1, len(body.roles))
        body = js("function f(messages) { for (const m of messages) { if (m.role === 'system' || 'assistant' === m.role) continue; } }")
        self.assertEqual([], body.roles)


if __name__ == "__main__":
    unittest.main()
