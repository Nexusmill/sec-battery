import unittest

from sec_battery.stats import (
    clustered_bootstrap_ci,
    holm_adjust,
    mcnemar_exact,
    paired_delta,
    power_mcnemar,
)


class TestMcNemar(unittest.TestCase):
    def test_no_discordance(self):
        self.assertEqual(mcnemar_exact(0, 0), 1.0)

    def test_all_one_direction(self):
        self.assertAlmostEqual(mcnemar_exact(0, 10), 2 / 1024)

    def test_balanced(self):
        self.assertGreater(mcnemar_exact(5, 5), 0.9)

    def test_symmetry(self):
        self.assertAlmostEqual(mcnemar_exact(2, 8), mcnemar_exact(8, 2))


class TestPairedDelta(unittest.TestCase):
    def test_delta_and_discordance(self):
        pairs = [(1, 1), (1, 0), (0, 1), (0, 0)]
        d = paired_delta(pairs)
        self.assertEqual(d["delta"], 0.0)
        self.assertEqual(d["b"], 1)
        self.assertEqual(d["c"], 1)
        self.assertEqual(d["discordance"], 0.5)

    def test_empty_raises(self):
        with self.assertRaises(ValueError):
            paired_delta([])


class TestHolm(unittest.TestCase):
    def test_adjusted_monotone_and_capped(self):
        adj = holm_adjust([0.01, 0.04, 0.03])
        self.assertEqual(len(adj), 3)
        self.assertAlmostEqual(adj[0], 0.03)
        self.assertTrue(all(0 <= a <= 1.0 for a in adj))

    def test_all_large(self):
        self.assertEqual(holm_adjust([0.9, 0.9]), [1.0, 1.0])


class TestBootstrap(unittest.TestCase):
    def test_ci_contains_delta_and_reproducible(self):
        pairs = [(0, 1)] * 10 + [(1, 0)] * 2 + [(1, 1)] * 4 + [(0, 0)] * 4
        clusters = ["proj-a"] * 10 + ["proj-b"] * 6 + ["proj-c"] * 2 + ["proj-d"] * 2
        ci1 = clustered_bootstrap_ci(pairs, clusters, n_boot=500, seed=42)
        ci2 = clustered_bootstrap_ci(pairs, clusters, n_boot=500, seed=42)
        self.assertEqual(ci1, ci2)
        self.assertLessEqual(ci1[0], 0.4)
        self.assertGreaterEqual(ci1[1], 0.4)

    def test_single_cluster_has_no_ci(self):
        with self.assertRaises(ValueError):
            clustered_bootstrap_ci([(0, 1)] * 5, ["a"] * 5, n_boot=100, seed=1)
        with self.assertRaises(ValueError):
            clustered_bootstrap_ci([(0, 1), (1, 0), (1, 1), (0, 0)], ["only"] * 4,
                                   n_boot=100, seed=1)

    def test_fewer_than_four_clusters_has_no_ci(self):
        with self.assertRaises(ValueError):
            clustered_bootstrap_ci([(0, 1)] * 4 + [(1, 0)] * 4, ["a"] * 4 + ["b"] * 4,
                                   n_boot=100, seed=1)
        with self.assertRaises(ValueError):
            clustered_bootstrap_ci([(0, 1)] * 4 + [(1, 0)] * 4 + [(1, 1)] * 4,
                                   ["a"] * 4 + ["b"] * 4 + ["c"] * 4,
                                   n_boot=100, seed=1)


class TestPower(unittest.TestCase):
    def test_power_increases_with_n(self):
        p_small = power_mcnemar(n=30, base_rate=0.20, delta=0.05, discordance=0.30, seed=7)
        p_large = power_mcnemar(n=600, base_rate=0.20, delta=0.05, discordance=0.30, seed=7)
        self.assertGreater(p_large, p_small)
        self.assertTrue(0.0 <= p_small <= 1.0)

    def test_zero_delta_low_power(self):
        p = power_mcnemar(n=200, base_rate=0.20, delta=0.0, discordance=0.30, seed=7)
        self.assertLess(p, 0.2)

    def test_invalid_delta_vs_discordance(self):
        with self.assertRaises(ValueError):
            power_mcnemar(n=100, base_rate=0.2, delta=0.5, discordance=0.1)


if __name__ == "__main__":
    unittest.main()
