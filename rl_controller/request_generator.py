import random
import json
import time
from typing import List, Dict, Any
from config import config

class RequestGenerator:
    def __init__(self):
        self.normal_requests = self._load_requests(config.NORMAL_REQUESTS_PATH)
        self.attack_requests = self._load_requests(config.ATTACK_REQUESTS_PATH)
        
        # Common attack patterns for dynamic generation
        self.attack_patterns = {
            'sql_injection': [
                "' OR '1'='1",
                "'; DROP TABLE users; --",
                "UNION SELECT * FROM users",
                "1' AND SLEEP(5) --"
            ],
            'xss': [
                "<script>alert('XSS')</script>",
                "<img src=x onerror=alert(1)>",
                "javascript:alert(document.cookie)",
                "<svg/onload=alert(1)>"
            ],
            'path_traversal': [
                "../../../etc/passwd",
                "..\\..\\..\\windows\\system32\\cmd.exe",
                "/proc/self/environ",
                "C:\\boot.ini"
            ],
            'command_injection': [
                "; ls -la",
                "| cat /etc/passwd",
                "`whoami`",
                "$(id)"
            ]
        }
    
    def _load_requests(self, filepath: str) -> List[Dict[str, Any]]:
        """Load HTTP requests from CSIC 2010 dataset"""
        requests = []
        
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Parse the CSIC 2010 format
            lines = content.split('\n')
            current_request = {}
            
            for line in lines:
                line = line.strip()
                if line.startswith('GET ') or line.startswith('POST '):
                    if current_request:
                        requests.append(current_request)
                    current_request = self._parse_request_line(line)
                elif ': ' in line and current_request:
                    key, value = line.split(': ', 1)
                    current_request['headers'][key] = value
            
            if current_request:
                requests.append(current_request)
                
        except Exception as e:
            print(f"Error loading requests from {filepath}: {e}")
            # Fallback to sample requests
            requests = self._generate_sample_requests()
        
        return requests
    
    def _parse_request_line(self, line: str) -> Dict[str, Any]:
        """Parse HTTP request line"""
        parts = line.split()
        if len(parts) >= 2:
            return {
                'method': parts[0],
                'path': parts[1],
                'headers': {},
                'body': None
            }
        return {'method': 'GET', 'path': '/', 'headers': {}, 'body': None}
    
    def _generate_sample_requests(self) -> List[Dict[str, Any]]:
        """Generate sample requests if dataset loading fails"""
        return [
            {
                'method': 'GET',
                'path': '/',
                'headers': {'User-Agent': 'Mozilla/5.0'},
                'body': None
            },
            {
                'method': 'GET',
                'path': '/vulnerabilities/sqli/',
                'headers': {'User-Agent': 'Mozilla/5.0'},
                'body': None
            },
            {
                'method': 'POST',
                'path': '/login.php',
                'headers': {'Content-Type': 'application/x-www-form-urlencoded'},
                'body': 'username=admin&password=password'
            }
        ]
    
    def generate_request_batch(self, batch_size: int = 50, 
                              attack_ratio: float = 0.3) -> List[Dict[str, Any]]:
        """Generate a batch of mixed normal and attack requests"""
        batch = []
        num_attacks = int(batch_size * attack_ratio)
        num_normal = batch_size - num_attacks
        
        # Add normal requests
        if self.normal_requests:
            batch.extend(random.sample(self.normal_requests, 
                                      min(num_normal, len(self.normal_requests))))
        
        # Add attack requests
        if self.attack_requests:
            attacks = random.sample(self.attack_requests, 
                                   min(num_attacks, len(self.attack_requests)))
            batch.extend(attacks)
        
        # If not enough requests, generate some dynamically
        while len(batch) < batch_size:
            if len(batch) < num_normal:
                batch.append(self._generate_normal_request())
            else:
                batch.append(self._generate_attack_request())
        
        random.shuffle(batch)
        return batch
    
    def _generate_normal_request(self) -> Dict[str, Any]:
        """Generate a normal HTTP request"""
        paths = ['/', '/index.php', '/about.html', '/contact.php', '/products/']
        methods = ['GET', 'POST']
        
        request = {
            'method': random.choice(methods),
            'path': random.choice(paths),
            'headers': {
                'User-Agent': random.choice([
                    'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
                    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)',
                    'Mozilla/5.0 (X11; Linux x86_64)'
                ]),
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.5'
            },
            'body': None
        }
        
        if request['method'] == 'POST':
            request['headers']['Content-Type'] = 'application/x-www-form-urlencoded'
            request['body'] = f'username=user{random.randint(1, 100)}&password=pass{random.randint(1000, 9999)}'
        
        return request
    
    def _generate_attack_request(self) -> Dict[str, Any]:
        """Generate an attack HTTP request"""
        attack_type = random.choice(list(self.attack_patterns.keys()))
        attack_payload = random.choice(self.attack_patterns[attack_type])
        
        if attack_type == 'sql_injection':
            path = f'/vulnerabilities/sqli/?id={attack_payload}'
        elif attack_type == 'xss':
            path = f'/vulnerabilities/xss/?name={attack_payload}'
        else:
            path = f'/vulnerabilities/upload/{attack_payload}'
        
        return {
            'method': random.choice(['GET', 'POST']),
            'path': path,
            'headers': {
                'User-Agent': 'Mozilla/5.0 (compatible; AttackBot/1.0)',
                'Accept': '*/*'
            },
            'body': None,
            'is_attack': True,
            'attack_type': attack_type
        }
    
    def get_request_labels(self, requests: List[Dict[str, Any]]) -> Dict[str, bool]:
        """Generate labels for requests (True for attack, False for normal)"""
        labels = {}
        for i, req in enumerate(requests):
            request_id = f"req_{i}_{int(time.time())}"
            labels[request_id] = req.get('is_attack', 'attack' in req.get('path', '').lower())
        return labels