# SentinelNet Rebuild Justification

## What changed

The original project was a row-based anomaly classifier built on a non-network proxy dataset. It has been rebuilt as a network-security monitoring system with these components:

1. Packet and flow collection through CSV ingestion or synthetic traffic generation
2. Feature engineering for network-centric indicators such as SYN pressure, throughput, entropy, auth failures, and port spread
3. AI detection engine using a multiclass random forest for:
   - Normal traffic
   - DDoS
   - Port scanning
   - Malware command-and-control
   - Data exfiltration
   - Unauthorized access
4. Alert generation with severity and recommended containment actions
5. Dashboard, alert queue, traffic event monitor, and analytics views
6. MongoDB storage for ingestions, traffic events, and alerts

## Why this is closer to the stated problem

This rebuild now matches the intended system architecture:

Network Traffic
-> Packet Collection
-> Feature Extraction
-> AI Model
-> Anomaly Detection
-> Alert System + Dashboard

It also aligns the examples of anomalous behavior with the actual detection labels surfaced in the product.

## Current implementation notes

1. The training pipeline uses a synthetic network-flow corpus, generated in code, to keep the project self-contained.
2. The app accepts batch flow records in CSV format rather than performing raw packet capture from a live interface.
3. The database retains operational history so the dashboard can show trends, alerts, and recent events.

## Honest limitation

This is a realistic application skeleton with a usable AI workflow, but it is still a demo environment. For production or academic evaluation against real cyber telemetry, the next step is to replace the synthetic dataset with a real network-flow dataset or live collector.

## Recommended next phase

1. Connect live packet capture or NetFlow/IPFIX export
2. Train on real datasets such as CIC-IDS2017, UNSW-NB15, or enterprise flow logs
3. Add analyst authentication and alert workflow states
4. Add streaming ingestion and push notifications
5. Add attack-family evaluation by environment, subnet, and time window
