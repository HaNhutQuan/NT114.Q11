import time
import json
import numpy as np
from environment import WAFTuningEnv
from agent import WAFDQNAgent, TrainingCallback
from config import config

def run_baseline():
    """Run baseline evaluation with default CRS rules"""
    print("Running baseline evaluation...")
    
    env = WAFTuningEnv()
    obs, _ = env.reset()
    
    # Test with default configuration
    baseline_results = []
    
    for episode in range(5):
        obs, _ = env.reset()
        episode_reward = 0
        episode_metrics = []
        
        for step in range(config.MAX_STEPS_PER_EPISODE):
            # Always take no action (action 0) for baseline
            obs, reward, terminated, truncated, info = env.step(0)
            episode_reward += reward
            episode_metrics.append(info['reward_components'])
            
            if terminated or truncated:
                break
        
        baseline_results.append({
            'episode': episode,
            'total_reward': episode_reward,
            'avg_detection_rate': np.mean([m['detection_rate'] for m in episode_metrics]),
            'avg_fp_rate': np.mean([m['false_positive_rate'] for m in episode_metrics]),
            'avg_tp': np.mean([m['true_positives'] for m in episode_metrics]),
            'avg_fp': np.mean([m['false_positives'] for m in episode_metrics])
        })
        
        print(f"Baseline Episode {episode}: Reward={episode_reward:.2f}, "
              f"DR={baseline_results[-1]['avg_detection_rate']:.3f}, "
              f"FP={baseline_results[-1]['avg_fp_rate']:.3f}")
    
    # Save baseline results
    with open(f"{config.RESULTS_PATH}/baseline_results.json", 'w') as f:
        json.dump(baseline_results, f, indent=2)
    
    return baseline_results

def train_rl_agent():
    """Train RL agent for WAF tuning"""
    print("Training RL agent...")
    
    # Create environment
    env = WAFTuningEnv()
    eval_env = WAFTuningEnv()  # Separate environment for evaluation
    
    # Create agent
    agent = WAFDQNAgent(env)
    
    # Create callback for evaluation
    callback = TrainingCallback(
        eval_env=eval_env,
        eval_freq=config.EVAL_FREQ,
        verbose=1
    )
    
    # Training
    start_time = time.time()
    agent.train(total_timesteps=config.TOTAL_TIMESTEPS, callback=callback)
    training_time = time.time() - start_time
    
    print(f"Training completed in {training_time:.2f} seconds")
    
    # Save final model
    agent.save()
    
    # Save evaluation results
    with open(f"{config.RESULTS_PATH}/training_results.json", 'w') as f:
        results = {
            'training_time': training_time,
            'total_timesteps': config.TOTAL_TIMESTEPS,
            'eval_results': callback.eval_results,
            'best_reward': callback.best_reward
        }
        json.dump(results, f, indent=2)
    
    return agent

def evaluate_agent(agent):
    """Evaluate trained agent"""
    print("\nEvaluating trained agent...")
    
    env = WAFTuningEnv()
    evaluation_results = []
    
    for episode in range(10):
        obs, _ = env.reset()
        episode_reward = 0
        episode_metrics = []
        actions_taken = []
        
        for step in range(config.MAX_STEPS_PER_EPISODE):
            action = agent.predict(obs, deterministic=True)
            obs, reward, terminated, truncated, info = env.step(action)
            
            episode_reward += reward
            episode_metrics.append(info['reward_components'])
            actions_taken.append({
                'step': step,
                'action': info['action'],
                'rule_id': info['rule_id'],
                'reward': reward
            })
            
            if terminated or truncated:
                break
        
        # Calculate episode statistics
        episode_stats = {
            'episode': episode,
            'total_reward': episode_reward,
            'avg_detection_rate': np.mean([m['detection_rate'] for m in episode_metrics]),
            'avg_fp_rate': np.mean([m['false_positive_rate'] for m in episode_metrics]),
            'avg_tp': np.mean([m['true_positives'] for m in episode_metrics]),
            'avg_fp': np.mean([m['false_positives'] for m in episode_metrics]),
            'num_actions': len([a for a in actions_taken if a['action'] != 'no_action']),
            'actions_taken': actions_taken[:5]  # Store first 5 actions
        }
        
        evaluation_results.append(episode_stats)
        
        print(f"Evaluation Episode {episode}: "
              f"Reward={episode_reward:.2f}, "
              f"DR={episode_stats['avg_detection_rate']:.3f}, "
              f"FP={episode_stats['avg_fp_rate']:.3f}, "
              f"Actions={episode_stats['num_actions']}")
    
    # Save evaluation results
    with open(f"{config.RESULTS_PATH}/final_evaluation.json", 'w') as f:
        json.dump(evaluation_results, f, indent=2)
    
    # Calculate overall statistics
    avg_dr = np.mean([r['avg_detection_rate'] for r in evaluation_results])
    avg_fp = np.mean([r['avg_fp_rate'] for r in evaluation_results])
    avg_reward = np.mean([r['total_reward'] for r in evaluation_results])
    
    print(f"\nOverall Performance:")
    print(f"Average Detection Rate: {avg_dr:.3f}")
    print(f"Average False Positive Rate: {avg_fp:.3f}")
    print(f"Average Reward: {avg_reward:.2f}")
    
    return evaluation_results

def main():
    """Main training pipeline"""
    print("=" * 60)
    print("WAF Rule Tuning using Reinforcement Learning")
    print("=" * 60)
    
    # Create results directory
    import os
    os.makedirs(config.RESULTS_PATH, exist_ok=True)
    os.makedirs(config.MODEL_SAVE_PATH, exist_ok=True)
    
    # Step 1: Baseline evaluation
    print("\n1. Running baseline evaluation...")
    baseline_results = run_baseline()
    
    # Step 2: Train RL agent
    print("\n2. Training RL agent...")
    agent = train_rl_agent()
    
    # Step 3: Evaluate trained agent
    print("\n3. Evaluating trained agent...")
    evaluation_results = evaluate_agent(agent)
    
    # Step 4: Compare results
    print("\n4. Performance Comparison:")
    print("-" * 40)
    
    baseline_dr = np.mean([r['avg_detection_rate'] for r in baseline_results])
    baseline_fp = np.mean([r['avg_fp_rate'] for r in baseline_results])
    
    rl_dr = np.mean([r['avg_detection_rate'] for r in evaluation_results])
    rl_fp = np.mean([r['avg_fp_rate'] for r in evaluation_results])
    
    print(f"Baseline - DR: {baseline_dr:.3f}, FP: {baseline_fp:.3f}")
    print(f"RL Tuned  - DR: {rl_dr:.3f}, FP: {rl_fp:.3f}")
    print(f"Improvement - DR: {((rl_dr - baseline_dr) / baseline_dr * 100):.1f}%, "
          f"FP reduction: {((baseline_fp - rl_fp) / baseline_fp * 100):.1f}%")
    
    print("\nTraining and evaluation completed successfully!")
    print(f"Results saved to: {config.RESULTS_PATH}")

if __name__ == "__main__":
    main()