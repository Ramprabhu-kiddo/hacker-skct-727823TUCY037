# Ram Prabhu - 727823TUCY037

import datetime
from tool_main import analyze_ssl

print("===== RUN TOOL STAGE =====")
print("Roll No: 727823TUCY037")
print("Timestamp:", datetime.datetime.now())

domains = ["google.com", "expired.badssl.com", "tls-v1-0.badssl.com"]

for d in domains:
    analyze_ssl(d)
