import unittest
from tools.pcde_runtime_supervisor import Budget

class RuntimeBudgetTests(unittest.TestCase):
    def test_default_budget(self):
        Budget().validate()
    def test_invalid_budget(self):
        for kwargs in ({"cpu_seconds":0},{"wall_seconds":181},{"address_bytes":True},
                       {"file_bytes":16*1024**2+1},{"open_files":257}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Budget(**kwargs).validate()
