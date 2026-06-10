# SentinelNet

SentinelNet is a Flask-based network anomaly monitoring system. It ingests network flow records, engineers security-focused features, classifies abnormal traffic with hybrid AI models, stores detections in the recommended `network_traffic`, `alerts`, and `users` schema, and exposes role-aware dashboards.

## Features

1. CSV flow ingestion
2. Synthetic traffic generation for demos
3. AI detection engine for:
   - DDoS
   - Port scanning
   - Malware command-and-control
   - Data exfiltration
   - Unauthorized access
4. Role-based authentication with encrypted password hashes
5. IP-based rate limiting for secure endpoints
6. Access and security-event log monitoring under `logs/`
7. Alert queue with severity and response guidance
8. Traffic event explorer
9. Analytics dashboard
10. Explainable AI cues for flagged traffic
11. IP geolocation enrichment
12. Threat-intelligence IP comparison
13. Real-time stream hooks for Kafka and Redis Streams
14. Deep-learning readiness panel for LSTM and CNN flow models

## Backend Structure

```text
/app
  /models
  /routes
  /services
  /utils
/datasets
/models
/static
/templates
main.py
```

## Local Run

```powershell
py -3.14 -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
$env:MONGODB_URI="mongodb+srv://<user>:<password>@<cluster>/<db>?retryWrites=true&w=majority"
$env:MONGODB_DB_NAME="sentinelnet"
$env:FLASK_DEBUG="true"
$env:SECRET_KEY="local-dev-secret"
$env:SEED_DEFAULT_USERS="true"
python main.py
```

Open `http://127.0.0.1:5000`.

## Python 3.14 Notes

The dependency set in this repository is pinned to Python 3.14-compatible releases.

Notes:

1. The scientific stack was updated to modern releases that publish CPython 3.14 wheels.
2. Deep-learning support remains optional. The app only checks whether TensorFlow or PyTorch is installed, so the base install stays usable even if those projects lag behind Python 3.14 support.
3. If older serialized `scikit-learn` artifacts are present under `models/`, the app will retrain and replace them automatically on startup.

## Database Configuration

This application is MongoDB-only. It requires a reachable `MONGODB_URI` at startup.

Set these environment variables for local development or Render:

1. `MONGODB_URI` with your MongoDB Atlas connection string
2. Optional: `MONGODB_DB_NAME=sentinelnet` or your preferred database name
3. `SECRET_KEY` for Flask sessions
4. Optional: override `ADMIN_PASSWORD`, `ANALYST_PASSWORD`, or `VIEWER_PASSWORD`

Example:

```powershell
$env:MONGODB_URI="mongodb+srv://<user>:<password>@<cluster>/<db>?retryWrites=true&w=majority"
$env:MONGODB_DB_NAME="sentinelnet"
```

## Render Deployment

This repository includes [`render.yaml`](./render.yaml) and [`Procfile`](./Procfile) for Render, configured for Python 3.14.3.

Before the first deploy, set:

1. `SECRET_KEY` if you do not want Render to auto-generate it
2. `MONGODB_URI` to your MongoDB Atlas connection string
3. Optional: `MONGODB_DB_NAME=sentinelnet` or your preferred database name
4. Optional: override the seeded passwords if you do not want the defaults

Render will start the app with:

```bash
gunicorn main:app
```

Render should probe:

```text
/healthz
```

Notes:

1. If MongoDB Atlas is configured correctly, application data is stored remotely.
2. Uploads and logs can stay on ephemeral local storage; the provided `render.yaml` points them to `/tmp/sentinelnet`.
3. Do not commit local virtual environments, logs, uploads, or database credentials.

## Default Accounts

When `SEED_DEFAULT_USERS=true`, startup ensures these accounts exist:

1. `admin` / `admin123`
2. `analyst` / `analyst123`
3. `viewer` / `viewer123`

## AI Model Training Pipeline

1. Load dataset
2. Clean data
3. Feature extraction
4. Train model
5. Evaluate accuracy
6. Save model to `models/model.pkl`

Prediction pipeline:

`Network traffic -> features -> model -> anomaly score`

Example dataset references used by the project design:

1. NSL-KDD
2. CICIDS2017
3. UNSW-NB15

The current repository still uses a synthetic flow generator so the full stack remains self-contained.

## Input schema

Upload CSV files with these columns:

`timestamp, source_ip, destination_ip, source_port, destination_port, protocol, packet_size, flow_duration, packet_count, bytes_transferred, connection_count, failed_logins, tcp_flags, payload_entropy, outbound_ratio, internal_to_external`

You can also download a sample template from the dashboard.

## Security Features

1. Role-based authentication
2. Encrypted password hashes via Werkzeug
3. Permission-guarded endpoints
4. In-memory rate limiting by client IP and endpoint
5. Log monitoring files:
   - `logs/access.log`
   - `logs/security.log`
