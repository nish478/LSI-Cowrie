"""Guard the isolated Streamlit Community Cloud entrypoint."""

import ast
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
ENTRYPOINT = ROOT / "streamlit_demo.py"


class PublicDemoEntrypointTests(unittest.TestCase):
    def test_entrypoint_has_no_operational_imports(self):
        tree = ast.parse(ENTRYPOINT.read_text(encoding="utf-8"))
        imports = [node for node in ast.walk(tree)
                   if isinstance(node, (ast.Import, ast.ImportFrom))]
        names = {alias.name.split(".")[0] for node in imports
                 if isinstance(node, ast.Import) for alias in node.names}
        names.update(node.module.split(".")[0] for node in imports
                     if isinstance(node, ast.ImportFrom) and node.module != "__future__")
        self.assertEqual(names, {"streamlit"})

    def test_entrypoint_renders_as_streamlit_app(self):
        from streamlit.testing.v1 import AppTest

        app = AppTest.from_file(str(ENTRYPOINT)).run(timeout=20)
        self.assertFalse(app.exception)
        self.assertIn("Synthetic demonstration only", app.sidebar.info[0].value)


if __name__ == "__main__":
    unittest.main()
