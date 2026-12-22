#!/usr/bin/env python3
"""Compute Cohen's kappa and raw agreement between Coder 1 and Coder 2."""
import csv, json
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DIR = REPO_ROOT / "irr_audit"
key = {x["blind_id"]: x for x in json.loads((DIR / "coder1_labels.json").read_text(encoding="utf-8"))}
c2_file = DIR / "blind_28runs_for_coder2.csv"

pairs = []
disagree = []
with c2_file.open("r", encoding="utf-8-sig") as f:
    for row in csv.DictReader(f):
        bid = row["blind_id"].strip()
        l2 = row["coder2_label (B1/B2/B3a/B3b)"].strip()
        if not l2:
            raise SystemExit(f"Missing coder2_label on {bid}!")
        l1 = key[bid]["coder1_label"]
        pairs.append((l1, l2))
        if l1 != l2:
            disagree.append((bid, key[bid]["run_id"], l1, l2, row.get("coder2_note", "")))

n = len(pairs)
po = sum(1 for a, b in pairs if a == b) / n
cats = ["B1", "B2", "B3a", "B3b"]
c1_cnt = Counter(a for a, _ in pairs)
c2_cnt = Counter(b for _, b in pairs)
pe = sum((c1_cnt[c] / n) * (c2_cnt[c] / n) for c in cats)
kappa = (po - pe) / (1 - pe) if pe < 1 else 1.0

print(f"n={n} | Raw agreement={po*100:.1f}% ({int(po*n)}/{n}) | pe={pe:.4f} | Cohen's kappa={kappa:.4f}")
print(f"Disagreements ({len(disagree)}):")
for d in disagree:
    print(" ", d)
