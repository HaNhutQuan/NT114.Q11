import torch
import numpy as np
from stable_baselines3 import DQN
from stable_baselines3.common.callbacks import BaseCallback
from typing import Dict, Any, List
import os
from config import config

class WAFDQNAgent:
    def __init__(self, env):
        self.env = env
        
        # Create DQN model
        self.model = DQN(
            "MlpPolicy",
            env,
            learning_rate=config.DQN_PARAMS['learning_rate'],
            buffer_size=config.DQN_PARAMS['buffer_size'],
            learning_starts=config.DQN_PARAMS['learning_starts'],
            batch_size=config.DQN_PARAMS['batch_size'],
            tau=config.DQN_PARAMS['tau'],
            gamma=config.DQN_PARAMS['gamma'],
            train_freq=config.DQN_PARAMS['train_freq'],
            gradient_steps=config.DQN_PARAMS['gradient_steps'],
            target_update_interval=config.DQN_PARAMS['target_update_interval'],
            exploration_fraction=config.DQN_PARAMS['exploration_fraction'],
            exploration_initial_eps=config.DQN_PARAMS['exploration_initial_eps'],
            exploration_final_eps=config.DQN_PARAMS['exploration_final_eps'],
            max_grad_norm=config.DQN_PARAMS['max_grad_norm'],
            verbose=1,
            tensorboard_log=f"{config.RESULTS_PATH}/tensorboard"
        )
        
        # Create save directory
        os.makedirs(config.MODEL_SAVE_PATH, exist_ok=True)
        
    def train(self, total_timesteps: int = None, callback: BaseCallback = None):
        """Train the agent"""
        if total_timesteps is None:
            total_timesteps = config.TOTAL_TIMESTEPS
        
        self.model.learn(
            total_timesteps=total_timesteps,
            callback=callback,
            log_interval=100
        )
    
    def predict(self, state: np.ndarray, deterministic: bool = False) -> int:
        """Predict action for given state"""
        action, _ = self.model.predict(state, deterministic=deterministic)
        return action
    
    def save(self, path: str = None):
        """Save the model"""
        if path is None:
            path = f"{config.MODEL_SAVE_PATH}/waf_dqn_model"
        
        self.model.save(path)
        print(f"Model saved to {path}")
    
    def load(self, path: str):
        """Load the model"""
        self.model = DQN.load(path, env=self.env)
        print(f"Model loaded from {path}")

class TrainingCallback(BaseCallback):
    def __init__(self, eval_env, eval_freq: int = 1000, verbose: int = 1):
        super(TrainingCallback, self).__init__(verbose)
        self.eval_env = eval_env
        self.eval_freq = eval_freq
        self.best_reward = -np.inf
        self.eval_results = []
        
    def _on_step(self) -> bool:
        # Evaluate every eval_freq steps
        if self.n_calls % self.eval_freq == 0:
            mean_reward, std_reward = self._evaluate_model()
            
            self.eval_results.append({
                'timestep': self.num_timesteps,
                'mean_reward': mean_reward,
                'std_reward': std_reward
            })
            
            # Save best model
            if mean_reward > self.best_reward:
                self.best_reward = mean_reward
                self.model.save(f"{config.MODEL_SAVE_PATH}/best_model")
                if self.verbose >= 1:
                    print(f"New best model saved with reward: {mean_reward:.2f}")
            
            # Log to tensorboard
            self.logger.record('eval/mean_reward', mean_reward)
            self.logger.record('eval/std_reward', std_reward)
            self.logger.dump(self.num_timesteps)
        
        return True
    
    def _evaluate_model(self, n_episodes: int = 5) -> tuple:
        """Evaluate the model"""
        episode_rewards = []
        
        for episode in range(n_episodes):
            obs, _ = self.eval_env.reset()
            episode_reward = 0
            terminated = False
            truncated = False
            
            while not (terminated or truncated):
                action, _ = self.model.predict(obs, deterministic=True)
                obs, reward, terminated, truncated, info = self.eval_env.step(action)
                episode_reward += reward
            
            episode_rewards.append(episode_reward)
        
        mean_reward = np.mean(episode_rewards)
        std_reward = np.std(episode_rewards)
        
        if self.verbose >= 1:
            print(f"Evaluation over {n_episodes} episodes: "
                  f"mean_reward={mean_reward:.2f} +/- {std_reward:.2f}")
        
        return mean_reward, std_reward