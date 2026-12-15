import unittest

from tests.helpers import scan_files

from permiscope.graph import build_graph, to_mermaid
from permiscope.model import (
    AccessGraph,
    Entrypoint,
    GraphEdge,
    GraphNode,
    Inventory,
    Library,
    ProjectSignals,
)


class Graph(unittest.TestCase):
    def test_nodes_edges_provenance(self):
        inventory = Inventory(
            libraries=[
                Library("jsonwebtoken", "npm", "9.0.0", "jwt", "jsonwebtoken", "package.json"),
                Library("permitio", "npm", "2.0.0", "authz", "Permit", "package.json"),
            ],
            frameworks=["Express"],
        )
        eps = [
            Entrypoint(
                id="GET /invoices/:id",
                kind="http",
                method="GET",
                path="/invoices/:id",
                framework="express",
                file="src/routes/invoices.ts",
                line=10,
                end_line=30,
                middleware=["requireAuth", "requireRole('admin')"],
                authn="enforced",
                authn_evidence=["requireAuth"],
                authz="role",
                authz_evidence=["requireRole('admin')"],
                data_ops=[],
            )
        ]
        from permiscope.model import DataOp
        eps[0].data_ops = [DataOp(line=20, model="invoice", op="read", text="findUnique", by_id=True)]
        signals = ProjectSignals(identity_mechanisms=["JWT (jsonwebtoken)"], role_literals={"admin": 3})
        g = build_graph(inventory=inventory, entrypoints=eps, mcp_servers=[], signals=signals)
        types = {n.type for n in g.nodes}
        self.assertIn("identity", types)
        self.assertIn("enforcement", types)
        self.assertIn("entrypoint", types)
        self.assertIn("resource", types)
        self.assertIn("role", types)
        edge_types = {e.type for e in g.edges}
        self.assertIn("protected_by", edge_types)
        self.assertIn("reads", edge_types)
        self.assertTrue(any(e.provenance in ("observed", "inferred") for e in g.edges))

    def test_mermaid_escapes_and_limit(self):
        nodes = [GraphNode(id=f"entrypoint:E{i}", type="entrypoint", label=f'GET /x"{i}")') for i in range(5)]
        edges = [
            GraphEdge(source=f"entrypoint:E{i}", target=f"entrypoint:E{(i+1)%5}", type="protected_by")
            for i in range(5)
        ]
        # add many edges to hit limit
        edges += [
            GraphEdge(source="entrypoint:E0", target=f"entrypoint:E{i}", type="reads") for i in range(50)
        ]
        g = AccessGraph(nodes=nodes, edges=edges)
        md = to_mermaid(g, limit=10)
        self.assertIn("flowchart LR", md)
        self.assertIn('  entrypoint_E0["GET /x#quot;0#quot;)"]', md)
        self.assertIn("omitted", md)
        self.assertNotIn('GET /x"0"', md)

    def test_mermaid_labels_quote_brackets_braces_and_markup(self):
        g = AccessGraph(nodes=[
            GraphNode(id="identity:supabase", type="identity", label="Supabase (@supabase/supabase-js)"),
            GraphNode(id="entrypoint:x", type="entrypoint", label="PUT /deals/{pk} [<script>alert(1)</script>] #1;"),
        ], edges=[GraphEdge(source="entrypoint:x", target="identity:supabase", type="authenticates_with")])
        md = to_mermaid(g)
        self.assertIn('  identity_supabase["Supabase (@supabase/supabase-js)"]', md)
        self.assertIn('  entrypoint_x["PUT /deals/{pk} [#lt;script#gt;alert(1)#lt;/script#gt;] #35;1;"]', md)
        self.assertIn("  entrypoint_x -->|authenticates with| identity_supabase", md)

    def test_mermaid_draws_one_node_per_id(self):
        ids = ["entrypoint:GET /user-profile/:id", "entrypoint:GET /user/profile/:id", "entrypoint:GET /é", "entrypoint:GET /ü"]
        g = AccessGraph(nodes=[GraphNode(id=i, type="entrypoint", label=i) for i in ids],
                        edges=[GraphEdge(source=s, target=f"resource:{n}", type="reads") for n, s in enumerate(ids)])
        lines = to_mermaid(g).splitlines()
        declared = [line.split("[", 1)[0].strip() for line in lines if "[" in line]
        self.assertEqual(4, len(set(declared)))
        self.assertEqual(4, len({line.split(" -->")[0] for line in lines if "-->" in line}))


class GraphViaScan(unittest.TestCase):
    def test_scan_populates_graph(self):
        result = scan_files({
            "package.json": '{"dependencies":{"express":"4.18.2","jsonwebtoken":"9.0.0"}}',
            "src/app.js": (
                "const express = require('express');\n"
                "const app = express();\n"
                "function auth(req,res,next){next()}\n"
                "app.use(auth);\n"
                "app.get('/invoices/:id', async (req,res) => {\n"
                "  const inv = await prisma.invoice.findUnique({ where: { id: req.params.id } });\n"
                "  res.json(inv);\n"
                "});\n"
            ),
        })
        self.assertGreater(len(result.graph.nodes), 0)
        self.assertTrue(any(n.type == "entrypoint" for n in result.graph.nodes))


if __name__ == "__main__":
    unittest.main()
