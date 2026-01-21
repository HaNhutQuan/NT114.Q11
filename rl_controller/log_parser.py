import json
import re
from typing import List, Dict, Any
from datetime import datetime

class ModSecLogParser:
    def __init__(self, log_path: str):
        self.log_path = log_path
        
    def parse_audit_log(self) -> List[Dict[str, Any]]:
        """Parse ModSecurity audit log entries"""
        entries = []
        
        try:
            with open(self.log_path, 'r') as f:
                content = f.read()
            
            # Split by audit log entries
            audit_entries = content.split('--')
            
            for entry in audit_entries:
                if not entry.strip():
                    continue
                    
                parsed = self._parse_single_entry(entry)
                if parsed:
                    entries.append(parsed)
                    
        except FileNotFoundError:
            print(f"Log file not found: {self.log_path}")
            
        return entries
    
    def _parse_single_entry(self, entry: str) -> Dict[str, Any]:
        """Parse a single audit log entry"""
        result = {
            'timestamp': None,
            'transaction_id': None,
            'request': {},
            'response': {},
            'rules_triggered': [],
            'anomaly_score': 0,
            'blocked': False
        }
        
        try:
            # Extract timestamp and transaction ID
            timestamp_match = re.search(r'\[(\d{2}/\w+/\d{4}:\d{2}:\d{2}:\d{2})', entry)
            if timestamp_match:
                result['timestamp'] = timestamp_match.group(1)
            
            tx_match = re.search(r'Unique ID: (\w+)', entry)
            if tx_match:
                result['transaction_id'] = tx_match.group(1)
            
            # Extract request information
            request_section = self._extract_section(entry, '--request--', '--')
            if request_section:
                result['request'] = self._parse_request_section(request_section)
            
            # Extract response information
            response_section = self._extract_section(entry, '--response--', '--')
            if response_section:
                result['response'] = self._parse_response_section(response_section)
            
            # Extract triggered rules
            rules = re.findall(r'\[id "(\d+)"\]', entry)
            result['rules_triggered'] = list(set(rules))
            
            # Extract anomaly score
            score_match = re.search(r'Anomaly Score: (\d+)', entry)
            if score_match:
                result['anomaly_score'] = int(score_match.group(1))
            
            # Check if blocked
            result['blocked'] = '403' in entry or 'blocked' in entry.lower()
            
        except Exception as e:
            print(f"Error parsing log entry: {e}")
            return None
            
        return result
    
    def _extract_section(self, entry: str, start_marker: str, end_marker: str) -> str:
        """Extract a section from audit log entry"""
        try:
            start_idx = entry.find(start_marker)
            if start_idx == -1:
                return ""
            
            start_idx += len(start_marker)
            end_idx = entry.find(end_marker, start_idx)
            
            if end_idx == -1:
                return entry[start_idx:].strip()
            else:
                return entry[start_idx:end_idx].strip()
        except:
            return ""
    
    def _parse_request_section(self, section: str) -> Dict[str, Any]:
        """Parse request section"""
        request = {
            'method': '',
            'path': '',
            'headers': {},
            'body': ''
        }
        
        lines = section.split('\n')
        if lines:
            # First line contains method and path
            first_line = lines[0].split()
            if len(first_line) >= 2:
                request['method'] = first_line[0]
                request['path'] = first_line[1]
            
            # Parse headers
            for line in lines[1:]:
                if ': ' in line:
                    key, value = line.split(': ', 1)
                    request['headers'][key] = value
        
        return request
    
    def _parse_response_section(self, section: str) -> Dict[str, Any]:
        """Parse response section"""
        response = {
            'status_code': 0,
            'headers': {}
        }
        
        lines = section.split('\n')
        for line in lines:
            if line.startswith('HTTP/'):
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        response['status_code'] = int(parts[1])
                    except:
                        pass
            elif ': ' in line:
                key, value = line.split(': ', 1)
                response['headers'][key] = value
        
        return response
    
    def calculate_metrics(self, entries: List[Dict[str, Any]], 
                         labels: Dict[str, bool]) -> Dict[str, float]:
        """Calculate performance metrics from log entries"""
        if not entries:
            return {
                'detection_rate': 0.0,
                'false_positive_rate': 0.0,
                'avg_anomaly_score': 0.0,
                'blocked_count': 0
            }
        
        tp = 0  # True Positives
        fp = 0  # False Positives
        tn = 0  # True Negatives
        fn = 0  # False Negatives
        total_score = 0
        blocked_count = 0
        
        for entry in entries:
            tx_id = entry.get('transaction_id')
            if not tx_id:
                continue
                
            is_attack = labels.get(tx_id, False)
            blocked = entry.get('blocked', False)
            score = entry.get('anomaly_score', 0)
            
            total_score += score
            
            if blocked:
                blocked_count += 1
            
            if is_attack and blocked:
                tp += 1
            elif not is_attack and blocked:
                fp += 1
            elif not is_attack and not blocked:
                tn += 1
            elif is_attack and not blocked:
                fn += 1
        
        total_attacks = tp + fn
        total_normal = fp + tn
        
        detection_rate = tp / total_attacks if total_attacks > 0 else 0.0
        false_positive_rate = fp / total_normal if total_normal > 0 else 0.0
        avg_anomaly_score = total_score / len(entries) if entries else 0.0
        
        return {
            'detection_rate': detection_rate,
            'false_positive_rate': false_positive_rate,
            'avg_anomaly_score': avg_anomaly_score,
            'blocked_count': blocked_count,
            'true_positives': tp,
            'false_positives': fp,
            'true_negatives': tn,
            'false_negatives': fn
        }