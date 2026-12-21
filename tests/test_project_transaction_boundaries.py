"""The project store keeps publication and recovery in one transaction owner."""
import unittest

from sim.app import AppState
from sim import projects, project_transactions


class ProjectTransactionBoundaryTests(unittest.TestCase):
    def test_store_uses_transaction_owner(self):
        for name in (
            "_write_at", "_publish_project", "_write_transaction_journal",
            "_recover_project_transactions", "_project_transaction",
            "_recover_interrupted_project_transaction", "_restore_interrupted_project_backup",
        ):
            with self.subTest(method=name):
                self.assertIs(getattr(AppState, name),
                              getattr(project_transactions.ProjectTransactionsMixin, name))
                self.assertNotIn(name, projects.ProjectStoreMixin.__dict__)

    def test_storage_contract_remains_available_to_existing_callers(self):
        for name in ("ID_RE", "MAX_PROJECT_BYTES", "PROJECT_BACKUP_FILE_RE",
                     "PROJECT_JOURNAL_FILE_RE", "PROJECT_TRANSACTION_FILE_RE"):
            with self.subTest(name=name):
                self.assertIs(getattr(projects, name), getattr(project_transactions, name))


if __name__ == "__main__":
    unittest.main()
