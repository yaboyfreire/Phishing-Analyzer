import os
import hashlib
import requests
import time
import re
from eml_parser import EmlParser
from dotenv import load_dotenv

load_dotenv()
VT_API_KEY = os.getenv("VT_API_KEY")
HEADERS = {"x-apikey": VT_API_KEY}

def get_vt_report(resource_type, resource_id):
    url = f"https://www.virustotal.com/api/v3/{resource_type}/{resource_id}"
    try:
        response = requests.get(url, headers=HEADERS)
        if response.status_code == 200:
            data = response.json()['data']
            stats = data['attributes']['last_analysis_stats']
            report = f"Malicious: {stats['malicious']} | Undetected: {stats['undetected']}"
            
            categories = data['attributes'].get('categories', {})
            if categories:
                top_category = list(categories.values())[0]
                report += f" | Category: {top_category}"
            return report
        return "No record found."
    except Exception:
        return "API Request Error."

def evaluate_headers(header_data):
    findings = []
    from_addr = header_data.get('from', '').lower()
    reply_to = header_data.get('reply-to', '').lower()
    return_path = header_data.get('return-path', '').lower()

    if reply_to and reply_to not in from_addr:
        findings.append(f"Header Mismatch: Reply-To ({reply_to}) differs from From address.")

    if return_path and return_path.strip('<>') not in from_addr:
        findings.append(f"Spoofing Risk: Return-Path does not match Sender domain.")

    return findings

def extract_ips(parsed_eml):
    ips = set()
    received_headers = parsed_eml['header'].get('received', [])
    for entry in received_headers:
        found = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', str(entry))
        for ip in found:
            if not ip.startswith(('10.', '192.168.', '127.', '172.16.', '172.17.', '172.18.', '172.19.', '172.2', '172.3')):
                ips.add(ip)
    return ips

def defang(text):
    return text.replace("http", "hXXp").replace(".", "[.]").replace("://", "[://]")

def analyze_eml(file_path):
    file_path = os.path.normpath(file_path)
    if not os.path.exists(file_path):
        return

    with open(file_path, 'rb') as f:
        raw_eml = f.read()

    parser = EmlParser(include_attachment_data=True, include_raw_body=True)
    parsed = parser.decode_email_bytes(raw_eml)

    print("-" * 70)
    print(f"ANALYSIS REPORT: {os.path.basename(file_path)}")
    print(f"SUBJECT: {parsed['header'].get('subject')}")
    print("-" * 70)

    print("\n[HEURISTIC ANALYSIS]")
    anomalies = evaluate_headers(parsed['header'])
    if not anomalies:
        print("  No header anomalies detected.")
    else:
        for anomaly in anomalies:
            print(f"  Warning: {anomaly}")

    origin_ips = extract_ips(parsed)
    if origin_ips:
        print("\n[SENDER IP REPUTATION]")
        for ip in origin_ips:
            print(f"  IP: {ip} | VT: {get_vt_report('ip_addresses', ip)}")

    seen_urls = set()
    for body_item in parsed.get('body', []):
        for uri in body_item.get('uri', []):
            seen_urls.add(uri)
    
    if seen_urls:
        for url in list(seen_urls)[:10]:
            url_hash = hashlib.sha256(url.encode()).hexdigest()
            print(f"  URL: {defang(url[:60])}...")
            print(f"  VT: {get_vt_report('urls', url_hash)}")

if __name__ == "__main__":
    directory = "emails/emails"
    
    metrics = {
        "files_processed": 0,
        "start_time": time.time()
    }

    if os.path.exists(directory):
        files = [f for f in os.listdir(directory) if f.endswith(".eml")]
        metrics["files_processed"] = len(files)

        for filename in files:
            analyze_eml(os.path.join(directory, filename))

        duration = round(time.time() - metrics["start_time"], 2)
        print("\n" + "=" * 70)
        print("PIPELINE EXECUTION SUMMARY")
        print("=" * 70)
        print(f"Files Processed: {metrics['files_processed']}")
        print(f"Execution Time:  {duration} seconds")
        print(f"System Status:   Complete")
        print("=" * 70)
    else:
        print(f"Directory Error: '{directory}' not found.")