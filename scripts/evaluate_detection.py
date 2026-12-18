
import json
import time
from pathlib import Path
from phishguard.analyzers import analyze_url

ROOT = Path(__file__).resolve().parent.parent
DATASET = ROOT / "samples/accuracy_tests/url_dataset.json"

dataset = json.loads(DATASET.read_text())

TP = FP = TN = FN = 0
results = []

start = time.perf_counter()

print("=" * 70)
print("PHISHGUARD - DETECTION EVALUATION")
print("=" * 70)

for item in dataset:
    url = item["url"]
    expected = item["expected"]

    result = analyze_url(
        url,
        use_intel=False,
        online=False
    )

    if result.error:
        raise RuntimeError(result.error)

    score = result.score

    verdict = str(result.verdict)

    if verdict in ("suspicious", "malicious"):
        predicted = "phishing"
    elif verdict == "likely_safe":
        predicted = "benign"
    else:
        raise RuntimeError(
            f"Unclassified analysis verdict: {verdict}"
        )

    if expected == "phishing" and predicted == "phishing":
        TP += 1
        classification = "True Positive"

    elif expected == "benign" and predicted == "phishing":
        FP += 1
        classification = "False Positive"

    elif expected == "benign" and predicted == "benign":
        TN += 1
        classification = "True Negative"

    else:
        FN += 1
        classification = "False Negative"

    results.append({
        "url": url,
        "expected": expected,
        "predicted": predicted,
        "score": score,
        "verdict": verdict,
        "classification": classification
    })

    print("\nURL:", url)
    print("Expected:", expected)
    print("Predicted:", predicted)
    print("Risk Score:", score)
    print("Classification:", classification)

total = TP + FP + TN + FN

accuracy = (TP + TN) / total if total else 0
precision = TP / (TP + FP) if TP + FP else 0
recall = TP / (TP + FN) if TP + FN else 0
f1 = (
    2 * precision * recall / (precision + recall)
    if precision + recall else 0
)

elapsed = time.perf_counter() - start

print("\n" + "=" * 70)
print("DETECTION PERFORMANCE")
print("=" * 70)

print("Total Samples:", total)
print("True Positives:", TP)
print("False Positives:", FP)
print("True Negatives:", TN)
print("False Negatives:", FN)

print(f"Accuracy: {accuracy:.2%}")
print(f"Precision: {precision:.2%}")
print(f"Recall: {recall:.2%}")
print(f"F1 Score: {f1:.2%}")
print(f"Execution Time: {elapsed:.4f} seconds")

report = {
    "total_samples": total,
    "classification_method": "backend_verdict",
    "external_intelligence": False,
    "dataset_type": "synthetic evaluation",
    "true_positives": TP,
    "false_positives": FP,
    "true_negatives": TN,
    "false_negatives": FN,
    "accuracy": accuracy,
    "precision": precision,
    "recall": recall,
    "f1_score": f1,
    "execution_time": elapsed,
    "results": results
}

output = ROOT / "reports/detection_evaluation.json"
output.parent.mkdir(parents=True, exist_ok=True)

output.write_text(json.dumps(report, indent=4))

print("\nReport saved:", output)
print("Evaluation completed.")
