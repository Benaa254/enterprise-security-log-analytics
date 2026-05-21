# Corporate Infrastructure Security & Network Log Analytics Pipeline

## 1. Project Overview & Business Problem
In enterprise operations, unauthorized access loops, distributed denial attacks, and brute-force intrusions degrade platform stability and expose sensitive operational systems to risk. This project builds an automated data pipeline that parses unstructured firewall transaction records, transforms them into structured dimensions, evaluates system threats, and structures them into a query-ready SQL database.

This project showcases how Python script libraries (`Pandas`, `Regex`) and relational environments (`SQLite3`) can be combined to optimize enterprise security auditing and access management.

## 2. Technical Toolkit & Infrastructure Architecture
* **Data Layer:** Semi-structured server logs (`.txt` stream logs with variable separation pipelines).
* **Ingestion & Data Engineering:** Python 3 (Regular Expressions Engine, File I/O Management).
* **Data Processing & Analytics:** Pandas DataFrames (Type enforcement, transactional frequency aggregation).
* **Relational Storage Staging:** SQLite Database Engine (Dynamic validation data persistence schema).

## 3. Data Transformation & Pipeline Logic
The production automation file parses messy records lines using structured capture group algorithms. The data cleaning engine handles several critical data steps:
1. **Regular Expression Parsing:** Raw string entries are mapped into separate parameters for Timestamp, IP Address, Connection Status, Bytes Transferred, and Requested Endpoint.
2. **Type Standardization:** Converts string date indices into proper UTC time profiles and casts network payloads into integers.
3. **Relational Database Export:** Automatically drops stale schemas to prevent storage fragmentation and loads structured tables securely using native connectors.

```python
# Core logic snippet showing capture group definitions using regular expressions
log_pattern = re.compile(
    r"(?P<timestamp>[\d-]+ [\d:]+) \| IP: (?P<ip_address>[\d\.]+) \| STATUS: (?P<status>\w+) \| BYTES: (?P<bytes>\d+) \| ENDPOINT: (?P<endpoint>\S+)"
)