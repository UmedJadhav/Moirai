from __future__ import annotations

import importlib.util
import pathlib
import sys
import tempfile
import unittest


SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "verify-production-docs.py"
SPEC = importlib.util.spec_from_file_location("verify_production_docs", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load production documentation validator")
validator = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = validator
SPEC.loader.exec_module(validator)


class ProductionDocumentationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temporary.name)
        directory = self.root / validator.DOCUMENT_ROOT
        directory.mkdir(parents=True)
        links = []
        for name in validator.REQUIRED_DOCUMENTS:
            path = directory / name
            if name == "README.md":
                continue
            path.write_text(f"# {name}\n", encoding="utf-8")
            links.append(f"[{name}]({name})")
        (directory / "README.md").write_text("\n".join(links) + "\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_complete_canonical_document_set_is_valid(self) -> None:
        report = validator.validate(self.root)
        self.assertEqual(report.documents, len(validator.REQUIRED_DOCUMENTS))
        self.assertEqual(report.local_links, len(validator.REQUIRED_DOCUMENTS) - 1)

    def test_missing_required_document_is_rejected(self) -> None:
        (self.root / validator.DOCUMENT_ROOT / "capacity.md").unlink()
        with self.assertRaisesRegex(validator.DocumentationError, "missing documentation"):
            validator.validate(self.root)

    def test_unindexed_required_document_is_rejected(self) -> None:
        index = self.root / validator.INDEX
        index.write_text(
            index.read_text(encoding="utf-8").replace("[limits.md](limits.md)\n", ""),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(validator.DocumentationError, "must link"):
            validator.validate(self.root)

    def test_broken_and_escaping_links_are_rejected(self) -> None:
        document = self.root / validator.DOCUMENT_ROOT / "protocol.md"
        document.write_text("[missing](missing.md)\n", encoding="utf-8")
        with self.assertRaisesRegex(validator.DocumentationError, "missing documentation"):
            validator.validate(self.root)
        document.write_text("[escape](../../../outside.md)\n", encoding="utf-8")
        with self.assertRaisesRegex(validator.DocumentationError, "escapes repository"):
            validator.validate(self.root)

    def test_symlink_and_oversized_document_are_rejected(self) -> None:
        document = self.root / validator.DOCUMENT_ROOT / "capacity.md"
        document.unlink()
        document.symlink_to(self.root / validator.DOCUMENT_ROOT / "limits.md")
        with self.assertRaisesRegex(validator.DocumentationError, "non-regular"):
            validator.validate(self.root)
        document.unlink()
        document.write_bytes(b"x" * (validator.MAX_DOCUMENT_BYTES + 1))
        with self.assertRaisesRegex(validator.DocumentationError, "byte limit"):
            validator.validate(self.root)

    def test_noncanonical_local_link_is_rejected(self) -> None:
        document = self.root / validator.DOCUMENT_ROOT / "protocol.md"
        document.write_text("[encoded](limits%2emd)\n", encoding="utf-8")
        with self.assertRaisesRegex(validator.DocumentationError, "non-canonical"):
            validator.validate(self.root)


if __name__ == "__main__":
    unittest.main()
