import os
from dataclasses import dataclass, field
from typing import List, Dict, Any

@dataclass
class RLConfig:
    # Environment settings
    STATE_WINDOW_SIZE: int = 100
    MAX_STEPS_PER_EPISODE: int = 50

    # State components
    STATE_COMPONENTS: List[str] = field(default_factory=lambda: [
        'false_positive_rate',
        'detection_rate',
        'avg_anomaly_score',
        'blocked_requests_count',
        'enabled_rules_ratio'
    ])

    # Action space
    ACTIONS: Dict[int, str] = field(default_factory=lambda: {
        0: 'no_action',
        1: 'disable_highest_fp_rule',
        2: 'reduce_paranoia_level',
        3: 'increase_paranoia_level',
        4: 'adjust_anomaly_threshold',
        5: 'enable_disabled_rule'
    })

    # Reward parameters
    REWARD_WEIGHTS: Dict[str, float] = field(default_factory=lambda: {
        'detection_rate': 10.0,
        'false_positive_rate': -15.0,
        'blocked_attacks': 2.0,
        'missed_attacks': -5.0,
        'rule_changes': -0.1
    })

    # DQN parameters
    DQN_PARAMS: Dict[str, Any] = field(default_factory=lambda: {
        'learning_rate': 1e-4,
        'buffer_size': 10000,
        'learning_starts': 1000,
        'batch_size': 64,
        'tau': 0.005,
        'gamma': 0.99,
        'train_freq': 4,
        'gradient_steps': 1,
        'target_update_interval': 1000,
        'exploration_fraction': 0.1,
        'exploration_initial_eps': 1.0,
        'exploration_final_eps': 0.05,
        'max_grad_norm': 10
    })

    # Training parameters
    TOTAL_TIMESTEPS: int = 100000
    EVAL_FREQ: int = 1000
    N_EVAL_EPISODES: int = 5
    SAVE_FREQ: int = 5000

    # WAF settings
    WAF_HOST: str = 'modsec'
    WAF_PORT: int = 80
    WEBAPP_HOST: str = 'webapp'
    WEBAPP_PORT: int = 80

    # Paths
    LOG_DIR: str = '/var/log/modsec'
    AUDIT_LOG_PATH: str = '/var/log/nginx/modsec_audit.log'
    MODEL_SAVE_PATH: str = '/app/experiments/models'
    RESULTS_PATH: str = '/app/experiments/results'

    # Dataset
    NORMAL_REQUESTS_PATH: str = '/app/data/csic2010/normalTrafficTraining.txt'
    ATTACK_REQUESTS_PATH: str = '/app/data/csic2010/anomalousTrafficTest.txt'

    # Rule tuning constraints
    MIN_PARANOIA_LEVEL: int = 1
    MAX_PARANOIA_LEVEL: int = 4
    MIN_ANOMALY_THRESHOLD: int = 5
    MAX_ANOMALY_THRESHOLD: int = 20


@dataclass
class WAFRule:
    id: str
    enabled: bool
    anomaly_score: float
    category: str
    description: str
    false_positive_count: int = 0
    detection_count: int = 0


config = RLConfig()
