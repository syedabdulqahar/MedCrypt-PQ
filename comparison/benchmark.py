"""Benchmark RSA+AES ('Old Lock') vs ML-KEM+AES ('New Lock') across medical reports."""

import argparse
import json
import secrets
import sys
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from Crypto.PublicKey import RSA

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from classical import rsa
from post_quantum import ml_kem

DEFAULT_REPORTS_DIR = PROJECT_ROOT / "data" / "reports"
DEFAULT_SAMPLE_REPORT = PROJECT_ROOT / "data" / "sample_report.txt"
DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent / "output"

ALGORITHMS = [
    {"id": "RSA-2048+AES", "family": "Classical (Old Lock)", "kind": "rsa", "param": 2048, "classical_bits": 112, "quantum_bits": 0, "shor_vulnerable": True},
    {"id": "RSA-3072+AES", "family": "Classical (Old Lock)", "kind": "rsa", "param": 3072, "classical_bits": 128, "quantum_bits": 0, "shor_vulnerable": True},
    {"id": "ML-KEM-512+AES", "family": "Post-Quantum (New Lock)", "kind": "ml_kem", "param": "ML-KEM-512", "classical_bits": 128, "quantum_bits": 128, "shor_vulnerable": False},
    {"id": "ML-KEM-768+AES", "family": "Post-Quantum (New Lock)", "kind": "ml_kem", "param": "ML-KEM-768", "classical_bits": 192, "quantum_bits": 192, "shor_vulnerable": False},
    {"id": "ML-KEM-1024+AES", "family": "Post-Quantum (New Lock)", "kind": "ml_kem", "param": "ML-KEM-1024", "classical_bits": 256, "quantum_bits": 256, "shor_vulnerable": False},
]


def _timed_ms(fn, *args):
    start = time.perf_counter()
    res = fn(*args)
    return res, (time.perf_counter() - start) * 1000.0


def _collect_reports(reports_dir: Path, include_sample: bool = True) -> list[Path]:
    files = sorted(reports_dir.glob("*.txt")) if reports_dir.is_dir() else []
    if include_sample and DEFAULT_SAMPLE_REPORT.is_file():
        files = [DEFAULT_SAMPLE_REPORT, *files]
    if not files:
        raise FileNotFoundError(f"No medical report .txt files found in {reports_dir}")
    return files


def _benchmark_single(report_path: Path, algo: dict, iterations: int) -> dict:
    plaintext = report_path.read_bytes()
    passphrase = secrets.token_urlsafe(16).encode("utf-8")

    if algo["kind"] == "rsa":
        (priv_pem, pub_pem), keygen_ms = _timed_ms(rsa.generate_keypair, algo["param"], passphrase)
        priv_key = RSA.import_key(priv_pem, passphrase=passphrase)
        pub_key = RSA.import_key(pub_pem)
        pub_bytes, priv_bytes = len(pub_pem), len(priv_pem)

        enc_times, dec_times = [], []
        ct = b""
        recovered = b""
        for _ in range(iterations):
            ct, t_enc = _timed_ms(rsa.encrypt_bytes, plaintext, pub_key)
            recovered, t_dec = _timed_ms(rsa.decrypt_bytes, ct, priv_key)
            enc_times.append(t_enc)
            dec_times.append(t_dec)
    else:
        (ek, dk), keygen_ms = _timed_ms(ml_kem.generate_keypair, algo["param"])
        pub_bytes, priv_bytes = len(ek), len(dk)

        enc_times, dec_times = [], []
        ct = b""
        recovered = b""
        for _ in range(iterations):
            ct, t_enc = _timed_ms(ml_kem.encrypt_bytes, plaintext, ek, algo["param"])
            recovered, t_dec = _timed_ms(ml_kem.decrypt_bytes, ct, dk)
            enc_times.append(t_enc)
            dec_times.append(t_dec)

    if recovered != plaintext:
        raise RuntimeError(f"Verification failed for {algo['id']} on {report_path.name}")

    enc_ms = sum(enc_times) / iterations
    dec_ms = sum(dec_times) / iterations
    return {
        "report": report_path.name,
        "report_bytes": len(plaintext),
        "algorithm": algo["id"],
        "family": algo["family"],
        "keygen_ms": round(keygen_ms, 4),
        "encrypt_ms": round(enc_ms, 4),
        "decrypt_ms": round(dec_ms, 4),
        "total_ms": round(keygen_ms + enc_ms + dec_ms, 4),
        "public_key_bytes": pub_bytes,
        "private_key_bytes": priv_bytes,
        "ciphertext_bytes": len(ct),
        "overhead_bytes": len(ct) - len(plaintext),
        "classical_security_bits": algo["classical_bits"],
        "quantum_security_bits": algo["quantum_bits"],
        "shor_vulnerable": algo["shor_vulnerable"],
        "verified": True,
    }


def _style_axis(ax) -> None:
    """Apply cohesive deep-navy dashboard styling to a matplotlib axis."""
    ax.set_facecolor("#0f172a")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#243356")
    ax.spines["bottom"].set_color("#243356")
    ax.tick_params(colors="#cbd5e1", labelsize=8.5)
    ax.yaxis.label.set_color("#94a3b8")
    ax.xaxis.label.set_color("#94a3b8")
    ax.title.set_color("#f1f5f9")
    ax.grid(axis="y", color="#1e293b", linestyle="--", linewidth=0.8, alpha=0.9)
    ax.set_axisbelow(True)


def _generate_charts(summary_df: pd.DataFrame, output_dir: Path) -> list[Path]:
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.sans-serif": ["Segoe UI", "DejaVu Sans", "Arial"],
        "axes.edgecolor": "#243356",
        "figure.facecolor": "#090e1a",
        "savefig.facecolor": "#090e1a",
        "text.color": "#e2e8f0",
    })
    algos = [a.replace("+", "\n+") for a in summary_df["algorithm"].tolist()]
    colors = ["#f43f5e" if v else "#22d3ee" for v in summary_df["shor_vulnerable"]]
    edges = ["#fb7185" if v else "#67e8f9" for v in summary_df["shor_vulnerable"]]
    chart_paths: list[Path] = []

    # 1. Timing comparison (Keygen vs Encrypt vs Decrypt)
    fig, axes = plt.subplots(1, 3, figsize=(14.5, 4.8), facecolor="#090e1a")
    for ax, col, title in [
        (axes[0], "keygen_ms", "Key Generation (ms)"),
        (axes[1], "encrypt_ms", "Encryption (ms)"),
        (axes[2], "decrypt_ms", "Decryption (ms)"),
    ]:
        _style_axis(ax)
        bars = ax.bar(algos, summary_df[col], color=colors, edgecolor=edges, linewidth=1.1, width=0.58)
        ax.set_title(title, fontsize=11, fontweight="bold", pad=10)
        ax.set_ylim(0, max(summary_df[col].max() * 1.18, 1.0))
        for bar in bars:
            h = bar.get_height()
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                h + max(summary_df[col].max() * 0.02, 0.2),
                f"{h:.1f}" if h >= 10 else f"{h:.2f}",
                ha="center",
                va="bottom",
                fontsize=8,
                fontweight="bold",
                color="#e2e8f0",
            )
    fig.suptitle(
        "Latency Comparison: Old Lock (Rose) vs. New Lock (Cyan)",
        fontsize=13,
        fontweight="bold",
        color="#f8fafc",
        y=0.98,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.93])
    timing_path = output_dir / "timing_comparison.png"
    fig.savefig(timing_path, dpi=160)
    plt.close(fig)
    chart_paths.append(timing_path)

    # 2. Key & Ciphertext Overhead Comparison
    fig, ax = plt.subplots(figsize=(10.5, 4.9), facecolor="#090e1a")
    _style_axis(ax)
    x = range(len(algos))
    w = 0.26
    b1 = ax.bar([i - w for i in x], summary_df["public_key_bytes"], width=w, label="Public Key (B)", color="#3b82f6", edgecolor="#60a5fa")
    b2 = ax.bar(x, summary_df["private_key_bytes"], width=w, label="Private Key (B)", color="#a855f7", edgecolor="#c084fc")
    b3 = ax.bar([i + w for i in x], summary_df["overhead_bytes"], width=w, label="Ciphertext Overhead (B)", color="#10b981", edgecolor="#34d399")
    ax.set_xticks(list(x))
    ax.set_xticklabels(algos)
    ax.set_ylabel("Size (bytes)", fontsize=9.5)
    ax.set_title("Key Sizes & Ciphertext Overhead: RSA+AES vs. ML-KEM+AES", fontsize=12, fontweight="bold", pad=12)
    ax.legend(frameon=True, facecolor="#0f172a", edgecolor="#243356", fontsize=8.5)
    max_sz = max(summary_df["private_key_bytes"].max(), summary_df["public_key_bytes"].max(), 100)
    ax.set_ylim(0, max_sz * 1.15)
    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + max_sz * 0.015, f"{int(h)}", ha="center", va="bottom", fontsize=7.2, color="#cbd5e1")
    fig.tight_layout()
    size_path = output_dir / "size_comparison.png"
    fig.savefig(size_path, dpi=160)
    plt.close(fig)
    chart_paths.append(size_path)

    # 3. Classical vs Quantum Security (Shor's Algorithm Impact)
    fig, ax = plt.subplots(figsize=(10.5, 4.7), facecolor="#090e1a")
    _style_axis(ax)
    x = range(len(algos))
    w = 0.34
    ax.bar([i - w / 2 for i in x], summary_df["classical_security_bits"], width=w, label="Classical Security (bits)", color="#3b82f6", edgecolor="#60a5fa")
    ax.bar([i + w / 2 for i in x], summary_df["quantum_security_bits"], width=w, label="Post-Quantum Security (bits)", color="#22c55e", edgecolor="#4ade80")
    ax.set_xticks(list(x))
    ax.set_xticklabels(algos)
    ax.set_ylabel("Effective Security (bits)", fontsize=9.5)
    ax.set_ylim(0, 300)
    ax.set_title("Quantum Attack Impact: Shor's Algorithm Breaks RSA (0 bits) vs. ML-KEM", fontsize=12, fontweight="bold", pad=12)
    ax.legend(frameon=True, facecolor="#0f172a", edgecolor="#243356", fontsize=8.5)
    for idx, q_bits in enumerate(summary_df["quantum_security_bits"]):
        label = "BROKEN (0 b)" if q_bits == 0 else f"{int(q_bits)} b"
        ax.text(
            idx + w / 2,
            q_bits + 6,
            label,
            ha="center",
            va="bottom",
            fontsize=8,
            fontweight="bold",
            color="#fda4af" if q_bits == 0 else "#86efac",
        )
    fig.tight_layout()
    sec_path = output_dir / "quantum_security_comparison.png"
    fig.savefig(sec_path, dpi=160)
    plt.close(fig)
    chart_paths.append(sec_path)

    return chart_paths


def run_benchmark(
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    iterations: int = 3,
    include_sample: bool = True,
) -> dict:
    """Run full RSA+AES vs ML-KEM+AES benchmark and export CSV, JSON, and PNG charts."""
    reports = _collect_reports(reports_dir, include_sample=include_sample)
    output_dir.mkdir(parents=True, exist_ok=True)

    rows = []
    for report in reports:
        for algo in ALGORITHMS:
            rows.append(_benchmark_single(report, algo, iterations))

    df = pd.DataFrame(rows)
    df.to_csv(output_dir / "benchmark_results.csv", index=False)

    summary_df = (
        df.groupby(["algorithm", "family", "classical_security_bits", "quantum_security_bits", "shor_vulnerable"], sort=False)
        .agg(
            reports_tested=("report", "count"),
            avg_report_bytes=("report_bytes", "mean"),
            keygen_ms=("keygen_ms", "mean"),
            encrypt_ms=("encrypt_ms", "mean"),
            decrypt_ms=("decrypt_ms", "mean"),
            total_ms=("total_ms", "mean"),
            public_key_bytes=("public_key_bytes", "mean"),
            private_key_bytes=("private_key_bytes", "mean"),
            overhead_bytes=("overhead_bytes", "mean"),
        )
        .reset_index()
    )
    summary_df.to_csv(output_dir / "benchmark_summary.csv", index=False)

    charts = _generate_charts(summary_df, output_dir)
    summary_payload = {
        "reports_count": len(reports),
        "iterations_per_report": iterations,
        "summary": summary_df.round(4).to_dict(orient="records"),
        "charts": [c.name for c in charts],
    }
    (output_dir / "benchmark_summary.json").write_text(
        json.dumps(summary_payload, indent=2), encoding="utf-8"
    )
    return summary_payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark RSA+AES vs ML-KEM+AES on medical reports.")
    parser.add_argument("--reports-dir", type=Path, default=DEFAULT_REPORTS_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--iterations", type=int, default=3)
    args = parser.parse_args()

    result = run_benchmark(args.reports_dir, args.output_dir, iterations=args.iterations)
    print(f"\nBenchmarked {result['reports_count']} medical reports (iterations={result['iterations_per_report']}):\n")
    for row in result["summary"]:
        status = "QUANTUM-VULNERABLE" if row["shor_vulnerable"] else "QUANTUM-SAFE"
        print(
            f"  {row['algorithm']:16s} | keygen={row['keygen_ms']:8.2f} ms | "
            f"enc={row['encrypt_ms']:6.2f} ms | dec={row['decrypt_ms']:6.2f} ms | "
            f"overhead={int(row['overhead_bytes']):4d} B | {status}"
        )
    print(f"\nSaved CSV, JSON, and charts to: {args.output_dir.resolve()}")


if __name__ == "__main__":
    main()
