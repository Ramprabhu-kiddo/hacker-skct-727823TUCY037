# student_name: Ram Prabhu
# roll_number: 727823TUCY037
# project_name: SSL/TLS Certificate Analyzer
# date: 2026-03-29

import ssl
import socket
from datetime import datetime

def analyze_ssl(domain):
    try:
        context = ssl.create_default_context()
        
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()

                print("\n==============================")
                print(f"Analyzing: {domain}")
                print("==============================")

                print("Issuer:", cert.get('issuer'))
                print("Valid From:", cert.get('notBefore'))
                print("Valid Till:", cert.get('notAfter'))

                expiry = datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")

                if expiry < datetime.utcnow():
                    print("❌ Certificate Expired")
                else:
                    print("✅ Certificate Valid")

                print("TLS Version:", ssock.version())

                if ssock.version() in ["TLSv1", "TLSv1.1"]:
                    print("⚠️ Weak TLS Version Detected")
                else:
                    print("🔒 Strong TLS")

    except Exception as e:
        print(f"Error analyzing {domain}: {e}")

if __name__ == "__main__":
    domains = ["google.com", "expired.badssl.com", "tls-v1-0.badssl.com"]
    for d in domains:
        analyze_ssl(d)
