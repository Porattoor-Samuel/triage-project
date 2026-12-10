import csv

import pytest

from evaluate_real_extension import evaluate, load_evaluation


def write_csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


def test_evaluation_counts_extraction_failures_as_end_to_end_misses(tmp_path):
    labels_path = tmp_path / "labels.csv"
    results_path = tmp_path / "results.csv"
    write_csv(labels_path, [
        {
            "sample_id": "A",
            "reviewer_1_label": "threat",
            "reviewer_2_label": "threat",
            "adjudicated_label": "",
        },
        {
            "sample_id": "B",
            "reviewer_1_label": "benign",
            "reviewer_2_label": "benign",
            "adjudicated_label": "",
        },
    ])
    write_csv(results_path, [
        {"sample_id": "A", "extraction_status": "extraction_failed", "extension_threat": ""},
        {"sample_id": "B", "extraction_status": "analyzed", "extension_threat": "No warning signs found"},
    ])

    output = evaluate(load_evaluation(labels_path, results_path))

    assert "TP=0 FP=0 TN=1 FN=1" in output
    assert "recall=0.0%" in output
    assert "Extension extraction coverage: 1/2 = 50.0%" in output


def test_disagreement_requires_adjudicated_label(tmp_path):
    labels_path = tmp_path / "labels.csv"
    results_path = tmp_path / "results.csv"
    write_csv(labels_path, [{
        "sample_id": "A",
        "reviewer_1_label": "threat",
        "reviewer_2_label": "benign",
        "adjudicated_label": "",
    }])
    write_csv(results_path, [{
        "sample_id": "A",
        "extraction_status": "analyzed",
        "extension_threat": "Suspicious",
    }])

    with pytest.raises(ValueError, match="requires adjudication"):
        load_evaluation(labels_path, results_path)


def test_uncertain_adjudications_are_excluded(tmp_path):
    labels_path = tmp_path / "labels.csv"
    results_path = tmp_path / "results.csv"
    write_csv(labels_path, [{
        "sample_id": "A",
        "reviewer_1_label": "uncertain",
        "reviewer_2_label": "uncertain",
        "adjudicated_label": "uncertain",
    }])
    write_csv(results_path, [{
        "sample_id": "A",
        "extraction_status": "analyzed",
        "extension_threat": "Needs caution",
    }])

    output = evaluate(load_evaluation(labels_path, results_path))

    assert "uncertain adjudications excluded: 1" in output
    assert "accuracy=N/A" in output
