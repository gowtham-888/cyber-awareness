"""Evaluate the rule checks against the built-in development or holdout set."""
import json, sys
from pathlib import Path
from rules import analyze_message, analyze_url, analyze_app

BASE = Path(__file__).resolve().parent

def predict(item):
    value = item["input"]
    if item["type"] == "message": result = analyze_message(value)
    elif item["type"] == "url": result = analyze_url(value)
    else: result = analyze_app(value["name"], value.get("package", ""), value.get("permissions", []), value.get("source", "unknown"))
    return result

def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("dev", "test"):
        raise SystemExit("Usage: python evaluate.py dev|test")
    mode = sys.argv[1]
    if mode == "test": print("Run once for the final result. Do not tune on this set.")
    items = json.loads((BASE / "tests" / f"{mode}_set.json").read_text(encoding="utf-8"))
    totals = {"overall": [0, 0, 0, 0]}; per_type = {}
    errors = []
    for item in items:
        actual = item["label"] == "scam"
        output = predict(item); predicted = output["label"] != "Safe"
        cm = per_type.setdefault(item["type"], [0, 0, 0, 0])
        cm[0 if actual and predicted else 1 if actual else 2 if predicted else 3] += 1
        totals["overall"][0 if actual and predicted else 1 if actual else 2 if predicted else 3] += 1
        if actual != predicted: errors.append((item, output))
    for name, cm in [*per_type.items(), ("overall", totals["overall"])]:
        tp, fn, fp, tn = cm; n = sum(cm)
        accuracy = (tp + tn) / n if n else 0
        precision = tp / (tp + fp) if tp + fp else 0
        recall = tp / (tp + fn) if tp + fn else 0
        fpr = fp / (fp + tn) if fp + tn else 0
        print(f"{name}: TP={tp} FN={fn} FP={fp} TN={tn} accuracy={accuracy:.3f} precision={precision:.3f} recall={recall:.3f} false_positive_rate={fpr:.3f}")
    print("Misclassified items:")
    for item, output in errors: print(f"- {item['type']} expected={item['label']} score={output['score']} label={output['label']} input={item['input']!r} reasons={output['reasons']}")

if __name__ == "__main__": main()
