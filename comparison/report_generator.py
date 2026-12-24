"""Generate realistic synthetic medical reports from the Synthea parquet dataset."""

import argparse
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA_DIR = PROJECT_ROOT / "data"
DEFAULT_OUTPUT_DIR = DEFAULT_DATA_DIR / "reports"


def generate_synthea_reports(
    data_dir: Path = DEFAULT_DATA_DIR,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    count: int = 10,
) -> list[Path]:
    """Build `count` patient medical report text files from Synthea parquet tables."""
    patients = pd.read_parquet(data_dir / "patients.parquet")
    conditions = pd.read_parquet(data_dir / "conditions.parquet")
    medications = pd.read_parquet(data_dir / "medications.parquet")
    encounters = pd.read_parquet(data_dir / "encounters.parquet")
    orgs = pd.read_parquet(data_dir / "organizations.parquet").set_index("Id")["NAME"].to_dict()

    # Pick patients who have both conditions and medications for rich, varied reports
    cond_counts = conditions.groupby("PATIENT").size()
    med_counts = medications.groupby("PATIENT").size()
    rich_ids = cond_counts.index.intersection(med_counts.index)
    selected = patients[patients["Id"].isin(rich_ids)].head(count)
    if len(selected) < count:
        selected = patients.head(count)

    output_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    for idx, (_, p) in enumerate(selected.iterrows(), start=1):
        pid = p["Id"]
        p_enc = encounters[encounters["PATIENT"] == pid].head(8)
        p_cond = conditions[conditions["PATIENT"] == pid].head(12)
        p_med = medications[medications["PATIENT"] == pid].head(12)

        lines = [
            "SYNTHETIC ELECTRONIC HEALTH RECORD (SYNTHEA)",
            "For Post-Quantum Cryptography Simulation Only — No Real PHI",
            "=" * 60,
            f"Patient ID:   {pid}",
            f"Name:         {p.get('PREFIX', '')} {p.get('FIRST', '')} {p.get('LAST', '')}".strip(),
            f"Gender:       {p.get('GENDER', 'N/A')} | Birthdate: {p.get('BIRTHDATE', 'N/A')}",
            f"Location:     {p.get('CITY', 'N/A')}, {p.get('STATE', 'N/A')} {p.get('ZIP', '')}",
            f"SSN (Synth):  {p.get('SSN', 'N/A')}",
            "",
            f"CLINICAL ENCOUNTERS ({len(p_enc)}):",
        ]
        for _, enc in p_enc.iterrows():
            org_name = orgs.get(enc.get("ORGANIZATION"), "Unknown Clinic")
            lines.append(
                f"  - [{enc.get('START', '')}] {enc.get('ENCOUNTERCLASS', '')}: "
                f"{enc.get('DESCRIPTION', '')} @ {org_name}"
            )

        lines.append("")
        lines.append(f"DIAGNOSED CONDITIONS ({len(p_cond)}):")
        for _, cond in p_cond.iterrows():
            lines.append(f"  - [{cond.get('START', '')}] {cond.get('CODE', '')}: {cond.get('DESCRIPTION', '')}")

        lines.append("")
        lines.append(f"PRESCRIBED MEDICATIONS ({len(p_med)}):")
        for _, med in p_med.iterrows():
            lines.append(
                f"  - [{med.get('START', '')}] {med.get('DESCRIPTION', '')} "
                f"(Reason: {med.get('REASONDESCRIPTION', 'N/A')})"
            )

        report_path = output_dir / f"synthea_report_{idx:02d}.txt"
        report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        generated.append(report_path)

    return generated


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Synthea medical reports.")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--count", type=int, default=10)
    args = parser.parse_args()

    paths = generate_synthea_reports(args.data_dir, args.output_dir, args.count)
    for path in paths:
        print(f"Generated {path.name} ({path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
