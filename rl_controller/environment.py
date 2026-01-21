import gymnasium as gym
import numpy as np
from gymnasium import spaces
import time
from typing import Dict
from config import config
from waf_manager import WAFManager
from log_parser import ModSecLogParser
from request_generator import RequestGenerator

class WAFTuningEnv(gym.Env):
    def __init__(self):
        super(WAFTuningEnv, self).__init__()
        
        # Initialize components
        self.waf_manager = WAFManager()
        self.log_parser = ModSecLogParser(config.AUDIT_LOG_PATH)
        self.request_gen = RequestGenerator()
        
        # State space: 5-dimensional continuous
        self.observation_space = spaces.Box(
            low=0.0, high=1.0, shape=(5,), dtype=np.float32
        )
        
        # Action space: 6 discrete actions
        self.action_space = spaces.Discrete(len(config.ACTIONS))
        
        # Episode tracking
        self.current_step = 0
        self.current_state = np.zeros(5, dtype=np.float32)
        self.request_labels = {}
        
        # Performance history
        self.performance_history = []
        
    def reset(self, seed=None, options=None):
        """Reset environment to initial state"""
        super().reset(seed=seed)
        
        self.current_step = 0
        self.performance_history = []
        
        # Clear audit log
        try:
            open(config.AUDIT_LOG_PATH, 'w').close()
        except:
            pass
        
        # Generate initial request batch
        self._send_initial_requests()
        
        # Get initial state
        self.current_state = self._get_state()
        
        return self.current_state, {}
    
    def step(self, action):
        if isinstance(action, np.ndarray):
            action = int(action.item())

        self.current_step += 1

        rule_id = None
        if action == 1:
            rule_id = self.waf_manager.get_highest_fp_rule()

        success = self.waf_manager.apply_rule_action(action, rule_id)

        if success and action != 0:
            self.waf_manager.restart_waf()
            time.sleep(2)

        self._send_request_batch()
        new_state = self._get_state()
        reward = self._calculate_reward()

        terminated = self.current_step >= config.MAX_STEPS_PER_EPISODE
        truncated = False

        self.current_state = new_state

        info = {
            "step": self.current_step,
            "action": config.ACTIONS[action],
            "rule_id": rule_id,
            "success": success,
            "reward_components": self._get_reward_components(),
        }

        return new_state, reward, terminated, truncated, info

    
    def _send_initial_requests(self):
        """Send initial batch of requests"""
        requests = self.request_gen.generate_request_batch(
            batch_size=config.STATE_WINDOW_SIZE,
            attack_ratio=0.5  # 50% attacks for initial testing
        )
        
        self.request_labels = self.request_gen.get_request_labels(requests)
        
        for req in requests:
            self.waf_manager.send_test_request(req)
            time.sleep(0.1)  # Small delay between requests
        
        time.sleep(2)  # Wait for logs to be written
    
    def _send_request_batch(self, batch_size: int = 20):
        """Send a new batch of requests"""
        requests = self.request_gen.generate_request_batch(
            batch_size=batch_size,
            attack_ratio=0.3  # 30% attacks in normal operation
        )
        
        new_labels = self.request_gen.get_request_labels(requests)
        self.request_labels.update(new_labels)
        
        for req in requests:
            self.waf_manager.send_test_request(req)
            time.sleep(0.05)
        
        time.sleep(1)
    
    def _get_state(self) -> np.ndarray:
        """Get current state from WAF logs"""
        # Parse recent logs
        entries = self.log_parser.parse_audit_log()
        recent_entries = entries[-config.STATE_WINDOW_SIZE:] if entries else []
        
        # Calculate metrics
        metrics = self.log_parser.calculate_metrics(recent_entries, self.request_labels)
        rule_stats = self.waf_manager.get_rule_stats()
        
        # Construct state vector
        state = np.array([
            metrics['false_positive_rate'],      # Component 0
            metrics['detection_rate'],           # Component 1
            metrics['avg_anomaly_score'] / 100,  # Component 2 (normalized)
            metrics['blocked_count'] / 100,      # Component 3 (normalized)
            rule_stats['enabled_ratio']          # Component 4
        ], dtype=np.float32)
        
        # Clip values to [0, 1]
        state = np.clip(state, 0.0, 1.0)
        
        # Store metrics for reward calculation
        self.current_metrics = metrics
        self.current_rule_stats = rule_stats
        
        return state
    
    def _calculate_reward(self) -> float:
        """Calculate reward based on current performance"""
        if not hasattr(self, 'current_metrics'):
            return 0.0
        
        reward = 0.0
        
        # Detection rate reward
        reward += config.REWARD_WEIGHTS['detection_rate'] * self.current_metrics['detection_rate']
        
        # False positive penalty
        reward += config.REWARD_WEIGHTS['false_positive_rate'] * self.current_metrics['false_positive_rate']
        
        # Blocked attacks bonus
        reward += config.REWARD_WEIGHTS['blocked_attacks'] * self.current_metrics['true_positives']
        
        # Missed attacks penalty
        reward += config.REWARD_WEIGHTS['missed_attacks'] * self.current_metrics['false_negatives']
        
        # Rule changes penalty (encourage stability)
        reward += config.REWARD_WEIGHTS['rule_changes'] * len(self.performance_history)
        
        # Store for analysis
        self.performance_history.append({
            'step': self.current_step,
            'dr': self.current_metrics['detection_rate'],
            'fp': self.current_metrics['false_positive_rate'],
            'reward': reward
        })
        
        return reward
    
    def _get_reward_components(self) -> Dict[str, float]:
        """Get individual components of the reward for analysis"""
        return {
            'detection_rate': self.current_metrics['detection_rate'],
            'false_positive_rate': self.current_metrics['false_positive_rate'],
            'true_positives': self.current_metrics['true_positives'],
            'false_positives': self.current_metrics['false_positives'],
            'true_negatives': self.current_metrics['true_negatives'],
            'false_negatives': self.current_metrics['false_negatives']
        }
    
    def render(self, mode: str = 'human'):
        """Render environment state"""
        if not hasattr(self, 'current_metrics'):
            return
        
        print(f"\nStep: {self.current_step}")
        print(f"State: {self.current_state}")
        print(f"Detection Rate: {self.current_metrics['detection_rate']:.3f}")
        print(f"False Positive Rate: {self.current_metrics['false_positive_rate']:.3f}")
        print(f"True Positives: {self.current_metrics['true_positives']}")
        print(f"False Positives: {self.current_metrics['false_positives']}")
        print(f"Enabled Rules: {self.current_rule_stats['enabled_rules']}/{self.current_rule_stats['total_rules']}")