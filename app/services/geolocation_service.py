import ipaddress


def geolocate_ip(ip: str) -> dict:
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return {"country": "Unknown", "city": "Unknown", "scope": "invalid"}

    if parsed.is_private:
        return {"country": "Internal Network", "city": "Private Segment", "scope": "internal"}

    first_octet = int(ip.split(".")[0])
    if first_octet < 40:
        return {"country": "United States", "city": "Ashburn", "scope": "external"}
    if first_octet < 80:
        return {"country": "Germany", "city": "Frankfurt", "scope": "external"}
    if first_octet < 120:
        return {"country": "Singapore", "city": "Singapore", "scope": "external"}
    if first_octet < 170:
        return {"country": "India", "city": "Mumbai", "scope": "external"}
    return {"country": "Brazil", "city": "Sao Paulo", "scope": "external"}
