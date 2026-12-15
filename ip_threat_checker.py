import os
import sys
import ipaddress
import requests

TIMEOUT = 10


def check_abuseipdb(ip):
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
    d = r.json()["data"]
    score = d["abuseConfidenceScore"]
    return {
        "bad": score >= 50,
        "info": f"abuse score {score}%, {d['totalReports']} reports, country {d.get('countryCode')}",
    }


def check_virustotal(ip):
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
    sus = stats.get("suspicious", 0)
    return {"bad": mal > 0, "info": f"{mal} malicious, {sus} suspicious engines"}


def check_otx(ip):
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
    return {"bad": pulses > 0, "info": f"found in {pulses} threat pulses"}


def check_crowdsec(ip):
    key = os.getenv("CROWDSEC_KEY")
    if not key:
        return None
    r = requests.get(
        f"https://cti.api.crowdsec.net/v2/smoke/{ip}",
        headers={"x-api-key": key},
        timeout=TIMEOUT,
    )
    if r.status_code == 404:
        return {"bad": False, "info": "IP not known to CrowdSec"}
    r.raise_for_status()
    rep = r.json().get("reputation", "unknown")
    return {"bad": rep in ("malicious", "suspicious"), "info": f"reputation {rep}"}


def check_pulsedive(ip):
    key = os.getenv("PULSEDIVE_KEY")
    if not key:
        return None
    r = requests.get(
        "https://pulsedive.com/api/info.php",
        params={"indicator": ip, "key": key},
        timeout=TIMEOUT,
    )
    if r.status_code == 404:
        return {"bad": False, "info": "IP not known to Pulsedive"}
    r.raise_for_status()
    risk = r.json().get("risk", "unknown")
    return {"bad": risk in ("medium", "high", "critical"), "info": f"risk level {risk}"}


SOURCES = {
    "AbuseIPDB": check_abuseipdb,
    "VirusTotal": check_virustotal,
    "AlienVault OTX": check_otx,
    "CrowdSec": check_crowdsec,
    "Pulsedive": check_pulsedive,
}

KEY_HELP = {
    "AbuseIPDB": "Get a free key at abuseipdb.com (Account > API), then set ABUSEIPDB_KEY.",
    "VirusTotal": "Get a free key at virustotal.com (Profile > API key), then set VT_KEY.",
    "AlienVault OTX": "Get a free key at otx.alienvault.com (Settings), then set OTX_KEY.",
    "CrowdSec": "Get a free key at app.crowdsec.net (CTI API keys), then set CROWDSEC_KEY.",
    "Pulsedive": "Get a free key at pulsedive.com (Account), then set PULSEDIVE_KEY.",
}


def main():
    ip = sys.argv[1] if len(sys.argv) > 1 else input("Enter an IP address: ").strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        print("That is not a valid IP address.")
        return

    print(f"\nChecking {ip} against {len(SOURCES)} threat intelligence sources:")
    print(", ".join(SOURCES.keys()))
    print("Please wait...\n")

    flagged, checked = 0, 0
    print(f"Results for {ip}\n" + "-" * 40)
    for name, func in SOURCES.items():
        try:
            res = func(ip)
        except requests.RequestException as e:
            print(f"{name}: error ({e})")
            continue
        if res is None:
            print(f"{name}: skipped, no API key found.")
            print(f"    -> {KEY_HELP[name]}")
            print("    -> Or paste your key into the os.getenv line of this source's function (local copy only).")
            continue
        checked += 1
        flagged += res["bad"]
        mark = "BAD " if res["bad"] else "OK  "
        print(f"{name}: [{mark}] {res['info']}")

    print("-" * 40)
    if checked == 0:
        print("No sources were checked. Add at least one API key.")
    elif flagged == 0:
        print(f"Verdict: looks clean (0 of {checked} sources flagged it)")
    elif flagged == 1:
        print(f"Verdict: SUSPICIOUS (1 of {checked} sources flagged it)")
    else:
        print(f"Verdict: MALICIOUS ({flagged} of {checked} sources flagged it)")


if __name__ == "__main__":
    main()
