# SOC Sentinel 🛡️

A Python-based mini Security Operations Center dashboard that analyzes login
logs and flags suspicious patterns.

## Features
- Possible brute-force login detection
- Multiple-username attempt detection
- Successful login after repeated failures
- Threat severity classification
- CSV upload and downloadable alert report
- Built-in simulated events for an immediate demo

## Tech Stack
Python, Streamlit, Pandas

## Run locally
```bash
pip install -r requirements.txt
streamlit run app.py
```

## CSV format
Your CSV must contain these columns: `timestamp`, `username`, `ip`, `status`.
Use `success` or `failed` for the status field.

## Disclaimer
This is an educational prototype using simple heuristic rules. Alerts are
indicators for further investigation, not proof of malicious activity.
Do not upload confidential or personal security logs to a public deployment.
