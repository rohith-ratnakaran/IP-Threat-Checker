# IP Threat Checker

A Python tool that checks one IP address against five free threat intelligence websites and prints a combined verdict: clean, suspicious, or malicious.

## How it works
1. You run the script and enter an IP address.
2. The script shows the list of websites it is about to check.
3. It sends the IP to each website through its API and collects the results.
4. It prints one line per website, marked OK or BAD, followed by a final verdict.

## Websites checked
- AbuseIPDB: abuse reports and confidence score
- VirusTotal: how many security engines flag the IP
- AlienVault OTX: threat pulses that mention the IP
- CrowdSec CTI: community reputation
- Pulsedive: risk level

## Verdict logic
- 0 sources flag the IP: looks clean
- 1 source flags it: suspicious
- 2 or more flag it: malicious

## Requirements
- Python 3
- The requests library: `pip install requests`

## Getting your free API keys
Each website needs its own free key. If a key is missing, the script skips that website and tells you where to get one.

| Website | Where to get the key |
|---|---|
| AbuseIPDB | abuseipdb.com, sign up, open the API tab, create a key |
| VirusTotal | virustotal.com, sign up, open your profile, copy the API key |
| AlienVault OTX | otx.alienvault.com, sign up, open settings, copy the OTX key |
| CrowdSec | app.crowdsec.net, sign up, create a CTI API key |
| Pulsedive | pulsedive.com, sign up, open your account page, copy the API key |

## Adding your keys
You have two options.

**Option 1: terminal (recommended).** Set the keys before running:

    export ABUSEIPDB_KEY=yourkey
    export VT_KEY=yourkey
    export OTX_KEY=yourkey
    export CROWDSEC_KEY=yourkey
    export PULSEDIVE_KEY=yourkey

**Option 2: edit the code.** Open ip_threat_checker.py on your own computer and find lines like this:

    key = os.getenv("VT_KEY")

Replace the part after the equals sign with your key in quotation marks:

    key = "your_real_key_here"

Do this for each website you want to use.

**Warning: never upload the edited file to GitHub. Anyone could see and use your key.**

## Usage
Run the script and type an IP when asked:

    python3 ip_threat_checker.py

Or pass the IP directly:

    python3 ip_threat_checker.py 8.8.8.8

## Example output
    Checking 8.8.8.8 against 5 threat intelligence websites:
      AbuseIPDB, VirusTotal, AlienVault OTX, CrowdSec, Pulsedive
    Please wait, collecting results...

    AbuseIPDB: [OK  ] abuse score 0%
    VirusTotal: [OK  ] 0 malicious, 0 suspicious engines
    ...
    Verdict: looks clean (0 of 5 sources flagged it)

## Disclaimer
For learning and defensive security use only. A clean result does not guarantee an IP is safe.
