import docker
import requests
import time
import re
from typing import List, Dict, Any, Optional
from config import config, WAFRule

class WAFManager:
    def __init__(self):
        self.client = docker.from_env()
        self.base_url = f"http://{config.WAF_HOST}:{config.WAF_PORT}"
        self.current_rules = self._load_initial_rules()
        self.current_paranoia = 1
        self.current_threshold = 5
        
    def _load_initial_rules(self) -> Dict[str, WAFRule]:
        """Load initial CRS rules configuration"""
        rules = {}
        
        # Define major CRS rule categories
        rule_categories = {
            '920': 'Protocol enforcement',
            '921': 'Protocol attack',
            '930': 'LFI attack',
            '931': 'RFI attack',
            '932': 'RCE attack',
            '933': 'PHP attack',
            '941': 'XSS attack',
            '942': 'SQLi attack',
            '949': 'Blocking evaluation'
        }
        
        for rule_id, description in rule_categories.items():
            rules[f"REQUEST-{rule_id}"] = WAFRule(
                id=f"REQUEST-{rule_id}",
                enabled=True,
                anomaly_score=5.0,
                category=rule_id,
                description=description
            )
        
        return rules
    
    def apply_rule_action(self, action: int, rule_id: Optional[str] = None) -> bool:
        """Apply RL action to WAF rules"""
        try:
            if action == 0:  # No action
                return True
                
            elif action == 1 and rule_id:  # Disable highest FP rule
                if rule_id in self.current_rules:
                    self.current_rules[rule_id].enabled = False
                    return True
                    
            elif action == 2:  # Reduce paranoia level
                if self.current_paranoia > config.MIN_PARANOIA_LEVEL:
                    self.current_paranoia -= 1
                    return self._update_paranoia_level()
                    
            elif action == 3:  # Increase paranoia level
                if self.current_paranoia < config.MAX_PARANOIA_LEVEL:
                    self.current_paranoia += 1
                    return self._update_paranoia_level()
                    
            elif action == 4:  # Adjust anomaly threshold
                if self.current_threshold < config.MAX_ANOMALY_THRESHOLD:
                    self.current_threshold += 1
                    return self._update_anomaly_threshold()
                elif self.current_threshold > config.MIN_ANOMALY_THRESHOLD:
                    self.current_threshold -= 1
                    return self._update_anomaly_threshold()
                    
            elif action == 5 and rule_id:  # Enable disabled rule
                if rule_id in self.current_rules:
                    self.current_rules[rule_id].enabled = True
                    return True
                    
            return False
            
        except Exception as e:
            print(f"Error applying action {action}: {e}")
            return False
    
    def _update_paranoia_level(self) -> bool:
        """Update paranoia level in WAF configuration"""
        try:
            # In production, this would modify the actual configuration file
            # For now, we simulate the effect
            print(f"Updated paranoia level to {self.current_paranoia}")
            return True
        except:
            return False
    
    def _update_anomaly_threshold(self) -> bool:
        """Update anomaly score threshold"""
        try:
            # Simulate configuration update
            print(f"Updated anomaly threshold to {self.current_threshold}")
            return True
        except:
            return False
    
    def get_rule_stats(self) -> Dict[str, Any]:
        """Get current rule statistics"""
        enabled_count = sum(1 for r in self.current_rules.values() if r.enabled)
        total_count = len(self.current_rules)
        
        return {
            'enabled_rules': enabled_count,
            'total_rules': total_count,
            'enabled_ratio': enabled_count / total_count if total_count > 0 else 0,
            'paranoia_level': self.current_paranoia,
            'anomaly_threshold': self.current_threshold
        }
    
    def get_highest_fp_rule(self) -> Optional[str]:
        """Identify rule with highest false positive rate"""
        if not self.current_rules:
            return None
            
        # Calculate FP rate for each enabled rule
        fp_rates = {}
        for rule_id, rule in self.current_rules.items():
            if rule.enabled and rule.false_positive_count + rule.detection_count > 0:
                total = rule.false_positive_count + rule.detection_count
                fp_rate = rule.false_positive_count / total
                fp_rates[rule_id] = fp_rate
        
        return max(fp_rates, key=fp_rates.get) if fp_rates else None
    
    def send_test_request(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """Send HTTP request through WAF and get response"""
        try:
            url = f"{self.base_url}{request_data.get('path', '/')}"
            method = request_data.get('method', 'GET')
            headers = request_data.get('headers', {})
            body = request_data.get('body', None)
            
            response = requests.request(
                method=method,
                url=url,
                headers=headers,
                data=body,
                timeout=10
            )
            
            return {
                'status_code': response.status_code,
                'blocked': response.status_code == 403,
                'headers': dict(response.headers),
                'response_time': response.elapsed.total_seconds()
            }
            
        except Exception as e:
            return {
                'error': str(e),
                'blocked': False,
                'status_code': 0
            }
    
    def restart_waf(self) -> bool:
        """Restart WAF container to apply configuration changes"""
        try:
            container = self.client.containers.get('modsec_waf')
            container.restart()
            time.sleep(5)  # Wait for restart
            return True
        except Exception as e:
            print(f"Error restarting WAF: {e}")
            return False