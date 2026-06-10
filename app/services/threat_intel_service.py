KNOWN_MALICIOUS_IPS = {
    "185.220.101.1": {"feed": "Abuse Feed", "threat": "Tor exit relay"},
    "45.155.205.233": {"feed": "SOC Curated IOC", "threat": "Credential attack source"},
    "103.245.13.66": {"feed": "Malware C2 Watchlist", "threat": "Command-and-control node"},
    "198.51.100.23": {"feed": "Project Demo IOC", "threat": "Simulated exfiltration host"},
}


def lookup_ip(ip: str) -> dict | None:
    return KNOWN_MALICIOUS_IPS.get(ip)


def compare_flow(source_ip: str, destination_ip: str) -> dict:
    source_match = lookup_ip(source_ip)
    destination_match = lookup_ip(destination_ip)
    return {
        "source_match": source_match,
        "destination_match": destination_match,
        "matched": bool(source_match or destination_match),
    }
