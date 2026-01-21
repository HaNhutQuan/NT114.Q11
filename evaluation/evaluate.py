import json
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from typing import Dict, Any, List

def load_results():
    """Load evaluation results"""
    with open('experiments/results/baseline_results.json', 'r') as f:
        baseline = json.load(f)
    
    with open('experiments/results/final_evaluation.json', 'r') as f:
        rl_tuned = json.load(f)
    
    return baseline, rl_tuned

def calculate_statistics(baseline: List[Dict], rl_tuned: List[Dict]):
    """Calculate performance statistics"""
    stats = {}
    
    # Baseline statistics
    stats['baseline'] = {
        'dr_mean': np.mean([r['avg_detection_rate'] for r in baseline]),
        'dr_std': np.std([r['avg_detection_rate'] for r in baseline]),
        'fp_mean': np.mean([r['avg_fp_rate'] for r in baseline]),
        'fp_std': np.std([r['avg_fp_rate'] for r in baseline]),
        'reward_mean': np.mean([r['total_reward'] for r in baseline]),
        'reward_std': np.std([r['total_reward'] for r in baseline])
    }
    
    # RL-tuned statistics
    stats['rl_tuned'] = {
        'dr_mean': np.mean([r['avg_detection_rate'] for r in rl_tuned]),
        'dr_std': np.std([r['avg_detection_rate'] for r in rl_tuned]),
        'fp_mean': np.mean([r['avg_fp_rate'] for r in rl_tuned]),
        'fp_std': np.std([r['avg_fp_rate'] for r in rl_tuned]),
        'reward_mean': np.mean([r['total_reward'] for r in rl_tuned]),
        'reward_std': np.std([r['total_reward'] for r in rl_tuned])
    }
    
    # Improvement percentages
    stats['improvement'] = {
        'dr_improvement': ((stats['rl_tuned']['dr_mean'] - stats['baseline']['dr_mean']) / 
                          stats['baseline']['dr_mean'] * 100),
        'fp_reduction': ((stats['baseline']['fp_mean'] - stats['rl_tuned']['fp_mean']) / 
                        stats['baseline']['fp_mean'] * 100),
        'reward_improvement': ((stats['rl_tuned']['reward_mean'] - stats['baseline']['reward_mean']) / 
                              abs(stats['baseline']['reward_mean']) * 100)
    }
    
    return stats

def generate_report(stats: Dict[str, Any]):
    """Generate performance report"""
    report = []
    report.append("=" * 60)
    report.append("WAF RULE TUNING WITH REINFORCEMENT LEARNING - EVALUATION REPORT")
    report.append("=" * 60)
    report.append("\nPERFORMANCE METRICS:")
    report.append("-" * 40)
    
    report.append(f"\n1. DETECTION RATE (True Positive Rate):")
    report.append(f"   Baseline: {stats['baseline']['dr_mean']:.3f} ± {stats['baseline']['dr_std']:.3f}")
    report.append(f"   RL-Tuned: {stats['rl_tuned']['dr_mean']:.3f} ± {stats['rl_tuned']['dr_std']:.3f}")
    report.append(f"   Improvement: {stats['improvement']['dr_improvement']:.1f}%")
    
    report.append(f"\n2. FALSE POSITIVE RATE:")
    report.append(f"   Baseline: {stats['baseline']['fp_mean']:.3f} ± {stats['baseline']['fp_std']:.3f}")
    report.append(f"   RL-Tuned: {stats['rl_tuned']['fp_mean']:.3f} ± {stats['rl_tuned']['fp_std']:.3f}")
    report.append(f"   Reduction: {stats['improvement']['fp_reduction']:.1f}%")
    
    report.append(f"\n3. REWARD (Combined Metric):")
    report.append(f"   Baseline: {stats['baseline']['reward_mean']:.2f} ± {stats['baseline']['reward_std']:.2f}")
    report.append(f"   RL-Tuned: {stats['rl_tuned']['reward_mean']:.2f} ± {stats['rl_tuned']['reward_std']:.2f}")
    report.append(f"   Improvement: {stats['improvement']['reward_improvement']:.1f}%")
    
    report.append("\n" + "=" * 60)
    report.append("CONCLUSION:")
    report.append("-" * 40)
    
    if stats['improvement']['fp_reduction'] > 0 and stats['improvement']['dr_improvement'] >= 0:
        report.append("✓ SUCCESS: RL tuning reduced false positives while maintaining or improving detection rate.")
    elif stats['improvement']['fp_reduction'] > 10:
        report.append("✓ SUCCESS: Significant reduction in false positives achieved.")
    else:
        report.append("⚠ PARTIAL SUCCESS: Further tuning needed.")
    
    report.append("\nRECOMMENDATIONS:")
    report.append("1. Continue training with more diverse attack patterns")
    report.append("2. Fine-tune reward function weights")
    report.append("3. Test on additional web applications")
    
    return '\n'.join(report)

def plot_results(baseline: List[Dict], rl_tuned: List[Dict], stats: Dict[str, Any]):
    """Generate visualization plots"""
    sns.set_style("whitegrid")
    fig, axes = plt.subplots(2, 2, figsize=(12, 10))
    
    # Data preparation
    baseline_dr = [r['avg_detection_rate'] for r in baseline]
    baseline_fp = [r['avg_fp_rate'] for r in baseline]
    rl_dr = [r['avg_detection_rate'] for r in rl_tuned]
    rl_fp = [r['avg_fp_rate'] for r in rl_tuned]
    
    # Plot 1: Detection Rate Comparison
    axes[0, 0].boxplot([baseline_dr, rl_dr], labels=['Baseline', 'RL-Tuned'])
    axes[0, 0].set_title('Detection Rate Comparison', fontsize=14, fontweight='bold')
    axes[0, 0].set_ylabel('Detection Rate', fontsize=12)
    axes[0, 0].grid(True, alpha=0.3)
    
    # Plot 2: False Positive Rate Comparison
    axes[0, 1].boxplot([baseline_fp, rl_fp], labels=['Baseline', 'RL-Tuned'])
    axes[0, 1].set_title('False Positive Rate Comparison', fontsize=14, fontweight='bold')
    axes[0, 1].set_ylabel('False Positive Rate', fontsize=12)
    axes[0, 1].grid(True, alpha=0.3)
    
    # Plot 3: Scatter plot DR vs FP
    axes[1, 0].scatter(baseline_fp, baseline_dr, alpha=0.6, label='Baseline', s=100)
    axes[1, 0].scatter(rl_fp, rl_dr, alpha=0.6, label='RL-Tuned', s=100)
    axes[1, 0].set_xlabel('False Positive Rate', fontsize=12)
    axes[1, 0].set_ylabel('Detection Rate', fontsize=12)
    axes[1, 0].set_title('DR vs FP Rate', fontsize=14, fontweight='bold')
    axes[1, 0].legend()
    axes[1, 0].grid(True, alpha=0.3)
    
    # Plot 4: Improvement percentages
    categories = ['Detection Rate', 'FP Reduction', 'Reward']
    improvements = [
        stats['improvement']['dr_improvement'],
        stats['improvement']['fp_reduction'],
        stats['improvement']['reward_improvement']
    ]
    
    colors = ['green' if x > 0 else 'red' for x in improvements]
    axes[1, 1].bar(categories, improvements, color=colors)
    axes[1, 1].set_title('Performance Improvement (%)', fontsize=14, fontweight='bold')
    axes[1, 1].set_ylabel('Percentage Improvement', fontsize=12)
    axes[1, 1].grid(True, alpha=0.3)
    
    # Add value labels on bars
    for i, v in enumerate(improvements):
        axes[1, 1].text(i, v + (1 if v >= 0 else -1), f'{v:.1f}%', 
                       ha='center', va='bottom' if v >= 0 else 'top', fontweight='bold')
    
    plt.tight_layout()
    plt.savefig('experiments/results/performance_comparison.png', dpi=300, bbox_inches='tight')
    plt.show()

def main():
    """Main evaluation function"""
    print("Loading evaluation results...")
    baseline, rl_tuned = load_results()
    
    print("Calculating statistics...")
    stats = calculate_statistics(baseline, rl_tuned)
    
    print("Generating report...")
    report = generate_report(stats)
    
    print(report)
    
    # Save report
    with open('experiments/results/evaluation_report.txt', 'w') as f:
        f.write(report)
    
    print("Generating visualizations...")
    plot_results(baseline, rl_tuned, stats)
    
    print("\nEvaluation completed!")
    print("Results saved to: experiments/results/")

if __name__ == "__main__":
    main()