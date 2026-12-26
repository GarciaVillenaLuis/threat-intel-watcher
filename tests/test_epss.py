import unittest
from epss import priority_band, rank

class TestEpss(unittest.TestCase):
    def test_bands(self):
        self.assertEqual(priority_band(0.9, 0.999), "critical")
        self.assertEqual(priority_band(0.2, 0.90), "high")
        self.assertEqual(priority_band(0.05, 0.85), "medium")
        self.assertEqual(priority_band(0.001, 0.10), "low")
    def test_rank_orders_by_epss_desc(self):
        rows = [{"cve": "CVE-1", "epss": "0.01", "percentile": "0.5"},
                {"cve": "CVE-2", "epss": "0.80", "percentile": "0.99"}]
        ranked = rank(rows)
        self.assertEqual([r["cve"] for r in ranked], ["CVE-2", "CVE-1"])
        self.assertEqual(ranked[0]["priority"], "critical")
    def test_rank_empty(self):
        self.assertEqual(rank([]), [])

if __name__ == "__main__":
    unittest.main()
