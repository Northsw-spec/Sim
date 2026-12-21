"""Source inspection and mapping coverage share the same import contract."""
import subprocess
import sys
import unittest

from sim import import_contract, import_coverage, importers


class ImportBoundaryTests(unittest.TestCase):
    def test_existing_imports_reexport_the_owning_objects(self):
        for owner, names in (
            (import_contract, ("ImportError", "ImportExpansionBudget", "sha256",
                               "MAX_IMPORT_MAPPINGS", "MAX_IMPORT_RECORDS",
                               "MAX_IMPORT_EXPANDED_CELLS")),
            (import_coverage, ("validate_mapping_shapes", "review_import_coverage")),
        ):
            for name in names:
                with self.subTest(name=name):
                    self.assertIs(getattr(importers, name), getattr(owner, name))

    def test_modules_can_be_imported_in_either_order(self):
        for modules in (("importers", "import_coverage"), ("import_coverage", "importers")):
            with self.subTest(modules=modules):
                code = "; ".join("import sim." + module for module in modules)
                subprocess.run([sys.executable, "-c", code], check=True)

    def test_coverage_errors_use_the_shared_contract(self):
        with self.assertRaises(import_contract.ImportError) as caught:
            import_coverage.validate_mapping_shapes({}, [], {}, {})
        self.assertEqual(caught.exception.code, "INVALID_MAPPING")


if __name__ == "__main__":
    unittest.main()
