import re

def analyze_log(log_file):
    ip_counts = {}
    # Looks for an IP address followed by 'failed' or 'error'
    pattern = re.compile(r'(\d+\.\d+\.\d+\.\d+).*?(failed|error)', re.IGNORECASE)

    try:
        with open(log_file, 'r') as file:
            for line in file:
                match = pattern.search(line)
                if match:
                    ip = match.group(1)
                    ip_counts[ip] = ip_counts.get(ip, 0) + 1
                    
        print("--- Security Log Summary ---")
        for ip, count in ip_counts.items():
            print(f"IP {ip}: {count} failed attempts")
            
    except FileNotFoundError:
        print("Log file not found. Check the file path.")

# Replace 'auth.log' with your actual log file path
analyze_log('auth.log')
