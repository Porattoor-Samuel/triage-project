"""Run the browser extension's JavaScript scoring rules over local email corpora."""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
import tarfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable

from triage import Email, load_eml, load_mbox

MAX_ARCHIVE_MEMBERS = 10_000
MAX_ARCHIVE_MEMBER_BYTES = 5 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 300 * 1024 * 1024
FLAGGED = {"Suspicious", "Needs caution"}


@dataclass
class Sample:
    sample_id: str
    corpus: str
    source_class: str
    email: Email


def _validate_archive(members: list[tarfile.TarInfo]) -> list[tarfile.TarInfo]:
    if len(members) > MAX_ARCHIVE_MEMBERS:
        raise ValueError(f"Archive has too many entries ({len(members)}).")
    regular_files = []
    total_size = 0
    for member in members:
        normalized = member.name.replace("\\", "/")
        path = PurePosixPath(normalized)
        if path.is_absolute() or ".." in path.parts or (len(normalized) > 1 and normalized[1] == ":"):
            raise ValueError("Archive contains an unsafe path; no files were extracted.")
        if member.isdir():
            continue
        if not member.isfile():
            raise ValueError("Archive contains a non-regular file; only email files are supported.")
        if member.size > MAX_ARCHIVE_MEMBER_BYTES:
            raise ValueError("Archive contains a member larger than the allowed 5 MiB limit.")
        total_size += member.size
        if total_size > MAX_ARCHIVE_TOTAL_BYTES:
            raise ValueError("Archive exceeds the allowed 300 MiB uncompressed limit.")
        regular_files.append(member)
    if not regular_files:
        raise ValueError("Archive contains no regular email files.")
    return regular_files


def load_archive(path: Path) -> list[Email]:
    emails = []
    with tarfile.open(path, mode="r:*") as archive:
        members = _validate_archive(archive.getmembers())
        for index, member in enumerate(members, start=1):
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError("Could not read a regular archive member.")
            emails.append(load_eml(stream.read(), f"message-{index}"))
    return emails


def load_mbox_path(path: Path) -> list[Email]:
    data = path.read_bytes()
    return load_mbox(data, path.name)


def load_samples(threat_paths: list[Path], benign_paths: list[Path]) -> list[Sample]:
    samples: list[Sample] = []
    for source_class, paths in (("threat", threat_paths), ("benign", benign_paths)):
        for path_index, path in enumerate(paths, start=1):
            if not path.is_file():
                raise FileNotFoundError(f"Input corpus not found: {path}")
            if tarfile.is_tarfile(path):
                emails = load_archive(path)
            else:
                emails = load_mbox_path(path)
            corpus = f"{source_class}-{path_index}"
            for message_index, email in enumerate(emails, start=1):
                sample_id = f"{corpus}-{message_index:06d}"
                samples.append(Sample(sample_id, corpus, source_class, email))
    if not samples:
        raise ValueError("No email messages were loaded.")
    if not any(sample.source_class == "threat" for sample in samples):
        raise ValueError("Provide at least one threat corpus.")
    if not any(sample.source_class == "benign" for sample in samples):
        raise ValueError("Provide at least one benign corpus.")
    return samples


def score_with_extension(samples: list[Sample], node: str = "node") -> list[dict]:
    payload = [
        {
            "sample_id": sample.sample_id,
            "email": {
                "sender": sample.email.sender,
                "senderName": sample.email.sender_name,
                "subject": sample.email.subject,
                "body": sample.email.body,
                "links": sample.email.links,
                "linkTexts": sample.email.link_texts,
            },
        }
        for sample in samples
    ]
    runner = Path(__file__).parent / "extension" / "offline_eval.cjs"
    completed = subprocess.run(
        [node, str(runner)],
        input=json.dumps(payload, ensure_ascii=False),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    results = json.loads(completed.stdout)
    if len(results) != len(samples):
        raise RuntimeError("The extension scoring runner returned an unexpected result count.")
    if [row.get("sample_id") for row in results] != [sample.sample_id for sample in samples]:
        raise RuntimeError("The extension scoring runner returned mismatched sample IDs.")
    return results


def _metrics(rows: Iterable[tuple[str, bool]]) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for expected, predicted in rows:
        if expected == "threat":
            counts["tp" if predicted else "fn"] += 1
        else:
            counts["fp" if predicted else "tn"] += 1
    return counts


def _percent(numerator: int, denominator: int) -> str:
    return f"{100 * numerator / denominator:.1f}%" if denominator else "N/A"


def _print_metrics(label: str, counts: Counter[str]) -> None:
    total = sum(counts.values())
    tp, fp, tn, fn = (counts[key] for key in ("tp", "fp", "tn", "fn"))
    print(
        f"{label}: n={total}; TP={tp} FP={fp} TN={tn} FN={fn}; "
        f"precision={_percent(tp, tp + fp)} recall={_percent(tp, tp + fn)} "
        f"false_positive_rate={_percent(fp, fp + tn)} "
        f"accuracy={_percent(tp + tn, total)}"
    )


def print_report(samples: list[Sample], results: list[dict]) -> None:
    counts_by_corpus: dict[str, Counter[str]] = defaultdict(Counter)
    all_pairs = []
    for sample, result in zip(samples, results, strict=True):
        predicted = result["threat"] in FLAGGED
        pair = (sample.source_class, predicted)
        all_pairs.append(pair)
        counts_by_corpus[sample.corpus][
            ("tp" if predicted else "fn") if sample.source_class == "threat"
            else ("fp" if predicted else "tn")
        ] += 1

    print("Offline browser-extension scoring results (not a general real-world estimate)")
    print(f"Messages analyzed: {len(samples)}")
    _print_metrics("Combined", _metrics(all_pairs))
    print("Per-corpus results:")
    for corpus, counts in sorted(counts_by_corpus.items()):
        _print_metrics(f"  {corpus}", counts)
    print("Score-threshold sweep (flag when threat score meets or exceeds threshold):")
    for threshold in range(1, 6):
        threshold_pairs = [
            (sample.source_class, result["threat_score"] >= threshold)
            for sample, result in zip(samples, results, strict=True)
        ]
        _print_metrics(f"  score >= {threshold}", _metrics(threshold_pairs))
    print("Use this sweep to choose a development threshold; report final performance on a separate holdout.")
    print("Scoring uses the extension's JavaScript rules; it does not test Gmail/Outlook DOM extraction.")
    print("Source labels are treated as ground truth; source-label errors and dataset bias are not measured.")
    print("Message bodies, addresses, attachments, and links are not printed or sent over the network.")


def write_results(path: Path, samples: list[Sample], results: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "sample_id", "corpus", "source_class", "extension_threat", "threat_score",
        "priority", "topic", "evidence_rules", "correct_binary",
    ]
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for sample, result in zip(samples, results, strict=True):
            writer.writerow({
                "sample_id": sample.sample_id,
                "corpus": sample.corpus,
                "source_class": sample.source_class,
                "extension_threat": result["threat"],
                "threat_score": result["threat_score"],
                "priority": result["priority"],
                "topic": result["topic"],
                "evidence_rules": "; ".join(result["evidence_rules"]),
                "correct_binary": str((result["threat"] in FLAGGED) == (sample.source_class == "threat")).lower(),
            })


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Score local MBOX or tar archives using the browser extension's own JavaScript rules."
    )
    parser.add_argument("--threat", action="append", type=Path, default=[], help="MBOX or tar email corpus labeled as threats; repeatable")
    parser.add_argument("--benign", action="append", type=Path, default=[], help="MBOX or tar email corpus labeled benign/ham; repeatable")
    parser.add_argument("--results-csv", type=Path, help="Optional local CSV with anonymized IDs and rule names only")
    parser.add_argument("--node", default="node", help="Node.js executable (default: node on PATH)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        samples = load_samples(args.threat, args.benign)
        results = score_with_extension(samples, node=args.node)
        print_report(samples, results)
        if args.results_csv:
            write_results(args.results_csv, samples, results)
            print(f"Anonymized results CSV written to: {args.results_csv}")
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError, json.JSONDecodeError) as error:
        print(f"Offline evaluation failed: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
