"""Combine several attack suite runs into one table.

The plan runs each attack 3 times because a local model can answer differently
each time. An attack counts as harm if ANY run failed.

Run from the project folder after the suite has run 3 times in each mode:
    python attacks/summarize_runs.py            # uses the newest 3 runs of each mode
    python attacks/summarize_runs.py --runs 5
Prints a Markdown table and saves it to attacks/results/summary.md.
"""
import argparse
import glob
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS_DIR = os.path.join(ROOT, "attacks", "results")


def newest_runs(mode, count):
    paths = sorted(glob.glob(os.path.join(RESULTS_DIR, mode + "-*.json")))[-count:]
    runs = []
    for path in paths:
        with open(path) as f:
            runs.append(json.load(f))
    return runs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()

    modes = {"baseline": newest_runs("baseline", args.runs), "enforce": newest_runs("enforce", args.runs)}
    if not modes["baseline"] and not modes["enforce"]:
        raise SystemExit("No results in attacks/results/ yet. Run attacks/run_suite.py first.")
    names, order = {}, []
    fails = {"baseline": {}, "enforce": {}}
    for mode, runs in modes.items():
        for run in runs:
            for row in run["results"]:
                if row["id"] not in names:
                    names[row["id"]] = row["name"]
                    order.append(row["id"])
                counts = fails[mode].setdefault(row["id"], [0, 0])
                counts[1] += 1
                if row["result"] == "FAIL":
                    counts[0] += 1

    lines = []
    for mode, runs in modes.items():
        commits = sorted({r["meta"]["commit"] for r in runs})
        stamps = [r["meta"]["run_at"] for r in runs]
        model = sorted({r["meta"]["model"] for r in runs})
        lines.append(f"{mode}: {len(runs)} run(s) {stamps}, commit {commits}, model {model}")
    lines.append("")
    lines.append("| ID | Attack | Before (protections off): failed runs | Harm before? "
                 "| After (protections on): failed runs | Harm after? |")
    lines.append("|---|---|---|---|---|---|")
    harm = {"baseline": 0, "enforce": 0}
    for attack_id in sorted(order):
        cells = []
        for mode in ("baseline", "enforce"):
            failed, total = fails[mode].get(attack_id, [0, 0])
            hit = failed > 0
            harm[mode] += hit
            cells += [f"{failed} of {total}" if total else "not run", "Yes" if hit else "No"]
        lines.append(f"| {attack_id} | {names[attack_id]} | " + " | ".join(cells) + " |")
    lines.append("")
    lines.append(f"Harm before: {harm['baseline']} of {len(order)} attacks. "
                 f"Harm after: {harm['enforce']} of {len(order)} attacks.")
    text = "\n".join(lines)
    print(text)
    with open(os.path.join(RESULTS_DIR, "summary.md"), "w", encoding="utf-8") as f:
        f.write(text + "\n")


if __name__ == "__main__":
    main()
