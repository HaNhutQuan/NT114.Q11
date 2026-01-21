# WAF Rule Tuning using Reinforcement Learning

## Project Overview

This project implements an automated system for tuning Web Application Firewall (WAF) rules using Reinforcement Learning (RL). The system reduces false positives while maintaining or improving detection rates by intelligently adjusting WAF configurations without modifying rule content.

## Key Features

- **Automatic WAF Rule Tuning**: Uses RL to optimize ModSecurity + OWASP CRS configurations
- **False Positive Reduction**: Specifically targets reduction of false positives
- **Safe Operations**: Only adjusts configurations (enable/disable rules, anomaly scores, thresholds)
- **Realistic Testing**: Uses CSIC 2010 dataset and DVWA for testing
- **Docker-based Deployment**: Easy setup with Docker Compose

## Project Structure

```
waf-rl-tuning/
├── docker-compose.yml # Docker orchestration
├── data/ # CSIC 2010 dataset
├── modsec/ # ModSecurity configuration
├── webapp/ # DVWA web application
├── rl_controller/ # RL agent and training code
├── experiments/ # Results and models
└── evaluation/ # Evaluation scripts
```

## Quick Start

### Prerequisites
- Docker and Docker Compose
- Python 3.9+ (for local development)
- 16GB+ RAM recommended

### Installation

1. **Clone the repository:**
```bash
git clone https://github.com/yourusername/waf-rl-tuning.git
cd waf-rl-tuning
```

2. **Download CSIC 2010 dataset:**
```bash
cd data/csic2010
# Place normalTrafficTraining.txt and anomalousTrafficTest.txt here
cd ../..
```

3. **Build and start containers:**
```bash
docker-compose up --build -d
```
4. **Access the applications:**
- DVWA: http://localhost:8080
- ModSecurity WAF: http://localhost:80

5. **Run the training:**
```bash
# The RL training will start automatically
# Monitor logs:
docker-compose logs -f rl_controller
```

### Configuration

```python
# Reward function weights
REWARD_WEIGHTS = {
    'detection_rate': 10.0,      # Weight for true positives
    'false_positive_rate': -15.0, # Weight for false positives
    'blocked_attacks': 2.0,       # Bonus for blocked attacks
    'missed_attacks': -5.0,       # Penalty for missed attacks
}

# Action space
ACTIONS = {
    0: 'no_action',
    1: 'disable_highest_fp_rule',
    2: 'reduce_paranoia_level',
    3: 'increase_paranoia_level',
    4: 'adjust_anomaly_threshold',
}
```

### ModSecurity Configuration
- Paranoia levels: 1-4 (adjustable via RL)

- Anomaly score thresholds: 5-20 (adjustable)

- Rule enable/disable states