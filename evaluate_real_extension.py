"""Evaluate recorded browser-extension results against independently reviewed labels."""
from __future__ import annotations

import csv
import sys
from collections import Counter
from pathlib import Path

REVIEW_LABELS = {"threat", "benign", "uncertain"}
THREAT_LABELS = {"suspicious", "needs caution", "no warning signs found"}
FLAGGED_LABELS = {"suspicious", "needs caution"}
EXTRACTION_STATUSES = {"analyzed", "extraction_failed", "wrong_message"}


def read_rows(path: Path, required: set[str]) -> dict[str, dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames is None:
            raise ValueError(f"{path}: missing CSV header")
        missing = required - set(reader.fieldnames)
        if missing:
            raise ValueError(f"{path}: missing columns: {', '.join(sorted(missing))}")

        rows: dict[str, dict[str, str]] = {}
        for line, raw in enumerate(reader, start=2):
            row = {key: (value or "").strip() for key, value in raw.items() if key is not None}
            sample_id = row.get("sample_id", "")
            if not sample_id:
                raise ValueError(f"{path}: row {line} has an empty sample_id")
            if sample_id in rows:
                raise ValueError(f"{path}: duplicate sample_id {sample_id!r}")
            rows[sample_id] = row
    return rows


def load_evaluation(labels_path: Path, results_path: Path) -> list[dict[str, str]]:
    labels = read_rows(
        labels_path,
        {"sample_id", "reviewer_1_label", "reviewer_2_label", "adjudicated_label"},
    )
    results = read_rows(
        results_path,
        {"sample_id", "extraction_status", "extension_threat"},
    )
    if labels.keys() != results.keys():
        missing_results = sorted(labels.keys() - results.keys())
        missing_labels = sorted(results.keys() - labels.keys())
        raise ValueError(
            f"Sample IDs differ; missing extension results: {missing_results}; "
            f"missing reviewer labels: {missing_labels}"
        )

    merged = []
    for sample_id, label_row in labels.items():
        reviewer_1 = label_row["reviewer_1_label"].lower()
        reviewer_2 = label_row["reviewer_2_label"].lower()
        adjudicated = label_row["adjudicated_label"].lower()
        if reviewer_1 not in REVIEW_LABELS or reviewer_2 not in REVIEW_LABELS:
            raise ValueError(f"{sample_id}: both reviewers must label threat, benign, or uncertain")
        if reviewer_1 != reviewer_2 and not adjudicated:
            raise ValueError(f"{sample_id}: reviewer disagreement requires adjudication")
        if adjudicated and adjudicated not in REVIEW_LABELS:
            raise ValueError(f"{sample_id}: invalid adjudicated label {adjudicated!r}")
        if not adjudicated:
            adjudicated = reviewer_1

        result_row = results[sample_id]
        status = result_row["extraction_status"].lower()
        threat = result_row["extension_threat"].lower()
        if status not in EXTRACTION_STATUSES:
            raise ValueError(f"{sample_id}: invalid extraction_status {status!r}")
        if status == "analyzed" and threat not in THREAT_LABELS:
            raise ValueError(f"{sample_id}: analyzed result needs a valid extension_threat")
        if status != "analyzed" and threat:
            raise ValueError(f"{sample_id}: leave extension_threat blank unless status is analyzed")

        merged.append({
            "sample_id": sample_id,
            "reviewer_1_label": reviewer_1,
            "reviewer_2_label": reviewer_2,
            "adjudicated_label": adjudicated,
            "extraction_status": status,
            "extension_threat": threat,
        })
    return merged


def percentage(numerator: int, denominator: int) -> str:
    return f"{100 * numerator / denominator:.1f}%" if denominator else "N/A"


def evaluate(rows: list[dict[str, str]]) -> str:
    labelled = [row for row in rows if row["adjudicated_label"] != "uncertain"]
    reviewer_rows = rows
    agreement = sum(row["reviewer_1_label"] == row["reviewer_2_label"] for row in reviewer_rows)

    counts: Counter[str] = Counter()
    extraction_counts: Counter[str] = Counter()
    analyzed_counts: Counter[str] = Counter()
    for row in labelled:
        truth_is_threat = row["adjudicated_label"] == "threat"
        was_analyzed = row["extraction_status"] == "analyzed"
        predicted_flag = was_analyzed and row["extension_threat"] in FLAGGED_LABELS
        extraction_counts[row["extraction_status"]] += 1
        counts["total"] += 1
        counts["coverage"] += was_analyzed
        counts["tp"] += truth_is_threat and predicted_flag
        counts["fn"] += truth_is_threat and not predicted_flag
        counts["fp"] += not truth_is_threat and predicted_flag
        counts["tn"] += not truth_is_threat and not predicted_flag
        if was_analyzed:
            analyzed_counts["total"] += 1
            analyzed_counts["tp"] += truth_is_threat and predicted_flag
            analyzed_counts["fn"] += truth_is_threat and not predicted_flag
            analyzed_counts["fp"] += not truth_is_threat and predicted_flag
            analyzed_counts["tn"] += not truth_is_threat and not predicted_flag

    lines = [
        "Real-email extension evaluation (pilot)",
        f"Rows reviewed: {len(rows)}; uncertain adjudications excluded: {len(rows) - len(labelled)}",
        f"Reviewer agreement: {agreement}/{len(reviewer_rows)} = {percentage(agreement, len(reviewer_rows))}",
        f"Extension extraction coverage: {counts['coverage']}/{counts['total']} = {percentage(counts['coverage'], counts['total'])}",
        (
            "End-to-end confusion counts (extraction failures and wrong-message reads count as not flagged): "
            f"TP={counts['tp']} FP={counts['fp']} TN={counts['tn']} FN={counts['fn']}"
        ),
        (
            "End-to-end metrics: "
            f"accuracy={percentage(counts['tp'] + counts['tn'], counts['total'])}, "
            f"precision={percentage(counts['tp'], counts['tp'] + counts['fp'])}, "
            f"recall={percentage(counts['tp'], counts['tp'] + counts['fn'])}, "
            f"false-positive-rate={percentage(counts['fp'], counts['fp'] + counts['tn'])}"
        ),
        (
            "Among successfully analyzed messages only: "
            f"TP={analyzed_counts['tp']} FP={analyzed_counts['fp']} "
            f"TN={analyzed_counts['tn']} FN={analyzed_counts['fn']}; "
            f"recall={percentage(analyzed_counts['tp'], analyzed_counts['tp'] + analyzed_counts['fn'])}"
        ),
        "Extraction outcomes: " + ", ".join(
            f"{status}={extraction_counts[status]}" for status in sorted(EXTRACTION_STATUSES)
        ),
        "This pilot is not a general real-world accuracy estimate; interpret it with its sample size and collection method.",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 2:
        print(
            "Usage: python evaluate_real_extension.py "
            "<reviewer_labels.csv> <extension_results.csv>",
            file=sys.stderr,
        )
        return 2
    try:
        rows = load_evaluation(Path(args[0]), Path(args[1]))
    except (OSError, ValueError) as error:
        print(f"Evaluation input error: {error}", file=sys.stderr)
        return 2
    if not rows:
        print("Evaluation input error: no samples found.", file=sys.stderr)
        return 2
    print(evaluate(rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
