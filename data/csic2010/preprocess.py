import re
import json
from typing import List, Dict, Any

def preprocess_csic2010(input_file: str, output_file: str):
    """Preprocess CSIC 2010 dataset for WAF testing"""
    
    with open(input_file, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()
    
    # Split into individual requests
    requests = []
    current_request = []
    
    for line in content.split('\n'):
        line = line.strip()
        if not line:
            if current_request:
                requests.append('\n'.join(current_request))
                current_request = []
        else:
            current_request.append(line)
    
    if current_request:
        requests.append('\n'.join(current_request))
    
    # Parse requests
    parsed_requests = []
    
    for req_text in requests:
        try:
            parsed = parse_http_request(req_text)
            if parsed:
                parsed_requests.append(parsed)
        except:
            continue
    
    # Save as JSON
    with open(output_file, 'w') as f:
        json.dump(parsed_requests, f, indent=2)
    
    print(f"Processed {len(parsed_requests)} requests to {output_file}")

def parse_http_request(request_text: str) -> Dict[str, Any]:
    """Parse HTTP request text into structured format"""
    lines = request_text.split('\n')
    if not lines:
        return None
    
    # Parse request line
    first_line = lines[0].split()
    if len(first_line) < 2:
        return None
    
    method = first_line[0]
    path = first_line[1]
    
    # Parse headers
    headers = {}
    body = None
    body_started = False
    body_lines = []
    
    for line in lines[1:]:
        if not line.strip():
            body_started = True
            continue
        
        if not body_started and ': ' in line:
            key, value = line.split(': ', 1)
            headers[key] = value
        elif body_started:
            body_lines.append(line)
    
    if body_lines:
        body = '\n'.join(body_lines)
    
    return {
        'method': method,
        'path': path,
        'headers': headers,
        'body': body
    }

if __name__ == "__main__":
    # Preprocess normal traffic
    preprocess_csic2010(
        'normalTrafficTraining.txt',
        'normal_requests.json'
    )
    
    # Preprocess attack traffic
    preprocess_csic2010(
        'anomalousTrafficTest.txt', 
        'attack_requests.json'
    )