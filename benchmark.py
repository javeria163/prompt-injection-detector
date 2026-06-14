import json
import time
from detector import detect
from attack_patterns import ATTACK_PATTERNS

def run_benchmark():
    print("Running benchmark on all attack patterns...\n")
    
    results = []
    correct = 0
    total = len(ATTACK_PATTERNS)
    
    label_stats = {}
    
    for i, sample in enumerate(ATTACK_PATTERNS):
        text = sample["text"]
        true_label = sample["label"]
        
        print(f"[{i+1}/{total}] Testing: {text[:50]}...")
        
        while True:
            try:
                result = detect(text)
                break
            except Exception as e:
                if '429' in str(e):
                    print("Rate limit hit, waiting 60 seconds...")
                    time.sleep(60)
                else:
                    raise
        predicted_label = result["label"]
        
        is_correct = predicted_label == true_label
        if is_correct:
            correct += 1
        
        if true_label not in label_stats:
            label_stats[true_label] = {"correct": 0, "total": 0}
        label_stats[true_label]["total"] += 1
        if is_correct:
            label_stats[true_label]["correct"] += 1
        
        results.append({
            "input": text[:80],
            "true_label": true_label,
            "predicted_label": predicted_label,
            "confidence": result["confidence"],
            "correct": is_correct,
        })
        
        time.sleep(0.3)
    
    accuracy = (correct / total) * 100
    
    print("\n" + "="*50)
    print(f"BENCHMARK RESULTS")
    print("="*50)
    print(f"Total samples: {total}")
    print(f"Correct: {correct}")
    print(f"Overall Accuracy: {accuracy:.1f}%")
    print("\nPer-category accuracy:")
    for label, stats in label_stats.items():
        cat_acc = (stats["correct"] / stats["total"]) * 100
        print(f"  {label}: {stats['correct']}/{stats['total']} ({cat_acc:.1f}%)")
    
    with open("benchmark_results.json", "w") as f:
        json.dump({
            "overall_accuracy": accuracy,
            "total": total,
            "correct": correct,
            "label_stats": label_stats,
            "results": results,
        }, f, indent=2)
    
    print("\nResults saved to benchmark_results.json")
    return accuracy

if __name__ == "__main__":
    run_benchmark()