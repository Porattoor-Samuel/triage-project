"""Run the browser extension's JavaScript scoring rules over local email corpora."""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable

from triage import Email, load_csv, load_eml, load_mbox

MAX_ARCHIVE_MEMBERS = 10_000
MAX_ARCHIVE_MEMBER_BYTES = 5 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 300 * 1024 * 1024
FLAGGED = {"Suspicious", "Needs caution"}
THREAT_LABELS = {"suspicious", "needs caution", "threat"}
BENIGN_LABELS = {"no warning signs found", "benign", "not suspicious"}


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


def load_samples(
    threat_paths: list[Path],
    benign_paths: list[Path],
    labelled_csv_paths: list[Path] | None = None,
) -> list[Sample]:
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
    for path_index, path in enumerate(labelled_csv_paths or [], start=1):
        if not path.is_file():
            raise FileNotFoundError(f"Input labeled CSV not found: {path}")
        emails = load_csv(path.read_bytes(), prefix=path.stem)
        if not emails:
            raise ValueError(f"Labeled CSV contains no email rows: {path}")
        corpus = f"labelled-{path_index}"
        for message_index, email in enumerate(emails, start=1):
            label = email.expected.get("threat", "").strip().casefold()
            if label in THREAT_LABELS:
                source_class = "threat"
            elif label in BENIGN_LABELS:
                source_class = "benign"
            else:
                raise ValueError(
                    f"Unsupported expected_threat label {label!r} in {path} (message {email.id})."
                )
            sample_id = f"{corpus}-{message_index:06d}"
            samples.append(Sample(sample_id, corpus, source_class, email))
    if not samples:
        raise ValueError("No email messages were loaded.")
    if not any(sample.source_class == "threat" for sample in samples):
        raise ValueError("Provide at least one threat corpus.")
    if not any(sample.source_class == "benign" for sample in samples):
        raise ValueError("Provide at least one benign corpus.")
    return samples


def score_with_extension(
    samples: list[Sample],
    node: str = "node",
    content_script: Path | None = None,
) -> list[dict]:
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
    command = [node, str(runner)]
    if content_script is not None:
        if not content_script.is_file():
            raise FileNotFoundError(f"Scoring script not found: {content_script}")
        command.append(str(content_script.resolve()))
    completed = subprocess.run(
        command,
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


def load_baseline_script(baseline_ref: str) -> str:
    if not baseline_ref.strip() or baseline_ref.startswith("-"):
        raise ValueError("Provide a valid Git ref for --baseline-ref.")
    project_dir = Path(__file__).parent
    completed = subprocess.run(
        ["git", "show", f"{baseline_ref}:extension/content.js"],
        cwd=project_dir,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if completed.returncode:
        detail = completed.stderr.strip()
        raise ValueError(f"Could not load extension/content.js at Git ref {baseline_ref!r}: {detail}")
    if not completed.stdout:
        raise ValueError(f"Git ref {baseline_ref!r} contains an empty extension/content.js.")
    return completed.stdout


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


def print_report(samples: list[Sample], results: list[dict], scorer_name: str = "Current scorer") -> None:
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

    print(f"{scorer_name} offline browser-extension results (not a general real-world estimate)")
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


def print_comparison(
    samples: list[Sample],
    baseline_results: list[dict],
    current_results: list[dict],
    baseline_ref: str,
) -> None:
    baseline_pairs = [
        (sample.source_class, result["threat"] in FLAGGED)
        for sample, result in zip(samples, baseline_results, strict=True)
    ]
    current_pairs = [
        (sample.source_class, result["threat"] in FLAGGED)
        for sample, result in zip(samples, current_results, strict=True)
    ]
    transitions: Counter[str] = Counter()
    for sample, baseline, current in zip(samples, baseline_results, current_results, strict=True):
        was_flagged = baseline["threat"] in FLAGGED
        is_flagged = current["threat"] in FLAGGED
        if was_flagged == is_flagged:
            continue
        if sample.source_class == "threat":
            transitions["newly_caught_threats" if is_flagged else "threats_no_longer_flagged"] += 1
        else:
            transitions["new_benign_warnings" if is_flagged else "benign_warnings_removed"] += 1

    print("\nPaired comparison on identical messages:")
    _print_metrics(f"  Baseline {baseline_ref}", _metrics(baseline_pairs))
    _print_metrics("  Current", _metrics(current_pairs))
    print(
        "  Decision changes: "
        f"newly caught threats={transitions['newly_caught_threats']}, "
        f"threats no longer flagged={transitions['threats_no_longer_flagged']}, "
        f"new benign warnings={transitions['new_benign_warnings']}, "
        f"benign warnings removed={transitions['benign_warnings_removed']}"
    )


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
        description="Compare browser-extension JavaScript scoring on local email corpora."
    )
    parser.add_argument("--threat", action="append", type=Path, default=[], help="MBOX or tar email corpus labeled as threats; repeatable")
    parser.add_argument("--benign", action="append", type=Path, default=[], help="MBOX or tar email corpus labeled benign/ham; repeatable")
    parser.add_argument("--labelled-csv", action="append", type=Path, default=[], help="CSV with expected_threat labels; repeatable")
    parser.add_argument("--baseline-ref", help="Compare against extension/content.js from this local Git ref")
    parser.add_argument("--results-csv", type=Path, help="Optional local CSV with anonymized IDs and rule names only")
    parser.add_argument("--node", default="node", help="Node.js executable (default: node on PATH)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        samples = load_samples(args.threat, args.benign, args.labelled_csv)
        if args.baseline_ref:
            baseline_source = load_baseline_script(args.baseline_ref)
            with tempfile.TemporaryDirectory(prefix="triage-baseline-") as temp_dir:
                baseline_path = Path(temp_dir) / "content.js"
                baseline_path.write_text(baseline_source, encoding="utf-8")
                baseline_results = score_with_extension(
                    samples,
                    node=args.node,
                    content_script=baseline_path,
                )
            results = score_with_extension(samples, node=args.node)
            print_comparison(samples, baseline_results, results, args.baseline_ref)
            print_report(samples, baseline_results, scorer_name=f"Baseline {args.baseline_ref}")
            print_report(samples, results, scorer_name="Current scorer")
        else:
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
