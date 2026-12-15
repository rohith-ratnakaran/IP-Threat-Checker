import os
import sys
import requests

TIMEOUT = 10


def abuseipdb(ip):
    key = os.getenv("ABUSEIPDB_KEY")
    if not key:
        return None
    r = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=TIMEOUT,
    )
    r.raise_for_status()
    score = r.json()["data"]["abuseConfidenceScore"]
    return {"detail": f"abuse confidence {score}%", "bad": score >= 50}


def virustotal(ip):
    key = os.getenv("VT_KEY")
    if not key:
        return None
    r = requests.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": key},
        timeout=TIMEOUT,
    )
    r.raise_for_status()
    stats = r.json()["data"]["attributes"]["last_analysis_stats"]
    mal = stats.get("malicious", 0)
    return {"detail": f"{mal} engines flagged malicious", "bad": mal >= 3}


def otx(ip):
    key = os.getenv("OTX_KEY")
    if not key:
        return None
    r = requests.get(
        f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
        headers={"X-OTX-API-KEY": key},
        timeout=TIMEOUT,
    )
    r.raise_for_status()
    pulses = r.json().get("pulse_info", {}).get("count", 0)
    return {"detail": f"appears in {pulses} threat pulses", "bad": pulses >= 3}


def greynoise(ip):
    key = os.getenv("GREYNOISE_KEY")
    headers = {"key": key} if key else {}
    r = requests.get(
        f"https://api.greynoise.io/v3/community/{ip}",
        headers=headers,
        timeout=TIMEOUT,
    )
    if r.status_code == 404:
        return {"detail": "not seen scanning the internet", "bad": False}
    r.raise_for_status()
    data = r.json()
    cls = data.get("classification", "unknown")
    return {"detail": f"classification {cls}", "bad": cls == "malicious"}


def internetdb(ip):
    r = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=TIMEOUT)
    if r.status_code == 404:
        return {"detail": "no exposed data found", "bad": False}
    r.raise_for_status()
    data = r.json()
    ports = data.get("ports", [])
    vulns = data.get("vulns", [])
    return {
        "detail": f"open ports {ports}, known vulns {len(vulns)}",
        "bad": len(vulns) > 0,
    }


SOURCES = {
    "AbuseIPDB": abuseipdb,
    "VirusTotal": virustotal,
    "AlienVault OTX": otx,
    "GreyNoise": greynoise,
    "Shodan InternetDB": internetdb,
}


def main():
    ip = sys.argv[1] if len(sys.argv) > 1 else input("Enter an IP address: ").strip()
    checked = 0
    flagged = 0
    print(f"\nChecking {ip}\n" + "-" * 40)
    for name, func in SOURCES.items():
        try:
            result = func(ip)
        except Exception as e:
            print(f"{name}: error ({e})")
            continue
        if result is None:
            print(f"{name}: skipped (no API key)")
            continue
        checked += 1
        flagged += result["bad"]
        mark = "BAD" if result["bad"] else "ok"
        print(f"{name}: [{mark}] {result['detail']}")
    print("-" * 40)
    if checked == 0:
        verdict = "NO DATA"
    elif flagged == 0:
        verdict = "CLEAN"
    elif flagged == 1:
        verdict = "SUSPICIOUS"
    else:
        verdict = "MALICIOUS"
    print(f"Verdict: {verdict} ({flagged} of {checked} sources flagged it)")


if __name__ == "__main__":
    main()
