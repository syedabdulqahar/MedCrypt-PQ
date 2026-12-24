import tempfile
import unittest
from pathlib import Path

from comparison.benchmark import run_benchmark


class BenchmarkTests(unittest.TestCase):
    def test_run_benchmark_generates_csv_json_and_charts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            reports_dir = tmp_dir / "reports"
            reports_dir.mkdir()
            (reports_dir / "r1.txt").write_text("Synthetic patient report 1", encoding="utf-8")
            out_dir = tmp_dir / "out"

            summary = run_benchmark(
                reports_dir=reports_dir,
                output_dir=out_dir,
                iterations=1,
                include_sample=False,
            )

            self.assertEqual(summary["reports_count"], 1)
            self.assertEqual(len(summary["summary"]), 5)
            self.assertTrue((out_dir / "benchmark_results.csv").is_file())
            self.assertTrue((out_dir / "benchmark_summary.csv").is_file())
            self.assertTrue((out_dir / "benchmark_summary.json").is_file())
            for chart in summary["charts"]:
                self.assertTrue((out_dir / chart).is_file())


if __name__ == "__main__":
    unittest.main()
