import os
import re
import sqlite3
import pandas as pd

# Define relative file pathways
LOG_FILE_PATH = os.path.join("data", "mock_server_logs.txt")
DATABASE_PATH = "security_audit_database.db"

def parse_server_logs(file_path):
    """Parses raw semi-structured text logs using Regular Expressions."""
    log_data = []
    
    # Check if file exists
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Target log file missing at: {file_path}")
        
    print("[*] Initiating parsing routine on raw system log files...")
    
    # Regular Expression pattern matching the structured string lines
    log_pattern = re.compile(
        r"(?P<timestamp>[\d-]+ [\d:]+) \| IP: (?P<ip_address>[\d\.]+) \| STATUS: (?P<status>\w+) \| BYTES: (?P<bytes>\d+) \| ENDPOINT: (?P<endpoint>\S+)"
    )
    
    with open(file_path, "r") as file:
        for line in file:
            match = log_pattern.search(line)
            if match:
                log_data.append(match.groupdict())
                
    # Transform list of dictionaries into a Pandas DataFrame
    df = pd.DataFrame(log_data)
    
    # Explicitly enforce correct operational data types
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["bytes"] = df["bytes"].astype(int)
    
    print(f"[+] Successfully extracted {len(df)} validated connection entries.")
    return df

def perform_security_analysis(df):
    """Executes programmatic data analysis metrics to identify potential threat vectors."""
    print("\n" + "="*50)
    print("        SECURITY DIAGNOSTIC AUDIT SUMMARY")
    print("="*50)
    
    # Metric 1: Total volume metrics
    total_attempts = len(df)
    failed_attempts = len(df[df["status"] == "FAILED"])
    failure_rate = (failed_attempts / total_attempts) * 100
    print(f"Total Traffic Logs Analyzed : {total_attempts}")
    print(f"Failed Authentication Hooks : {failed_attempts} ({failure_rate:.2f}%)")
    
    # Metric 2: Isolate Brute-Force indicators (IPs with > 3 failed requests)
    print("\n[-] FLAG: High-Frequency Authentication Anomalies:")
    failed_df = df[df["status"] == "FAILED"]
    ip_failures = failed_df["ip_address"].value_counts()
    suspicious_ips = ip_failures[ip_failures >= 3]
    
    if not suspicious_ips.empty:
        for ip, count in suspicious_ips.items():
            print(f"  • Source IP: {ip} flagged with {count} sequential failed queries.")
    else:
        print("  • No suspicious persistent failure footprints recorded.")
        
    # Metric 3: Identify Directory Traversal or unauthorized administrative probing
    print("\n[-] FLAG: Restricted Directory Access Probes Detected:")
    restricted_endpoints = ["/admin/login", "/wp-login.php", "/etc/passwd", "/ssh/auth"]
    probed_critical = df[df["endpoint"].isin(restricted_endpoints)]
    
    for idx, row in probed_critical.iterrows():
        print(f"  • [{row['timestamp']}] Target: {row['endpoint']} <- Attacking Origin IP: {row['ip_address']}")
    print("="*50 + "\n")

def export_to_sqlite(df, db_path):
    """Exports structured Pandas dataframe smoothly into a localized relational SQLite table."""
    print(f"[*] Establishing link to relational engine instance: {db_path}")
    connection = sqlite3.connect(db_path)
    cursor = connection.cursor()
    
    # Drop table if it exists to ensure clean execution resets
    cursor.execute("DROP TABLE IF EXISTS network_security_logs;")
    
    # Export structural data rows
    df.to_sql("network_security_logs", connection, index=False, if_exists="append")
    
    # Verify records database write insertion
    cursor.execute("SELECT COUNT(*) FROM network_security_logs;")
    recorded_rows = cursor.fetchone()[0]
    
    connection.commit()
    connection.close()
    print(f"[+] Relational storage pipeline complete. {recorded_rows} database rows committed securely.")

if __name__ == "__main__":
    try:
        # Run the full pipeline
        cleaned_df = parse_server_logs(LOG_FILE_PATH)
        perform_security_analysis(cleaned_df)
        export_to_sqlite(cleaned_df, DATABASE_PATH)
        print("\n[SUCCESS] Pipeline executed perfectly. Ready for production staging upload!")
    except Exception as e:
        print(f"\n[CRITICAL ERROR] Pipeline execution halted: {e}")