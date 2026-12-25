# ThreatLens

A small security operations (SOC) web dashboard. Upload server logs, detect attacks and track each alert.

## Detects
- SSH brute force, and a successful login after it (MITRE ATT&CK T1110)
- SQL injection, cross-site scripting and path traversal attempts in web logs (T1190)

## Built with
Python, Flask, SQLite, HTML and CSS.

## Security measures
Hashed passwords, CSRF tokens, parameterised SQL, escaped output, per-user data, login rate limit, upload size limit, security headers, safe CSV export.

## Run
    pip install -r requirements.txt
    python app.py
Open http://127.0.0.1:5000, create an account and upload a file from `samples/`.

## Test
    python -m unittest

    ## Dashboard
![Dashboard](screenshot.png)

## Limitations
- Pattern rules can miss attacks or raise false alarms
- Rate limit and sessions reset on restart
- Uploading the same log twice duplicates alerts
- For local use: not hardened for public hosting
