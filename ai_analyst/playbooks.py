"""Static SOC knowledge per attack category.

This is reference knowledge (what the attack class is, MITRE ATT&CK mapping, standard
investigation and response steps). It never contains facts about a specific incident:
those come only from the alerts and the incident engine.
"""

from __future__ import annotations

from typing import TypedDict


class Technique(TypedDict):
    id: str
    name: str


class Playbook(TypedDict):
    title: str
    description: str
    why_suspicious: str
    impact: str
    mitre: list[Technique]
    investigation_steps: list[str]
    response_actions: list[str]


PLAYBOOKS: dict[str, Playbook] = {
    "Brute Force": {
        "title": "Credential brute force",
        "description": (
            "Repeated authentication attempts against a network service (in CIC-IDS2017: "
            "FTP-Patator on port 21 and SSH-Patator on port 22) trying many passwords."
        ),
        "why_suspicious": (
            "Many short connections from one source to the same login service in a short "
            "time window match automated password guessing, not normal user logins."
        ),
        "impact": (
            "If a password is guessed, the attacker gets an interactive account on the target "
            "and can move further into the network."
        ),
        "mitre": [
            {"id": "T1110", "name": "Brute Force"},
            {"id": "T1110.001", "name": "Password Guessing"},
        ],
        "investigation_steps": [
            "Check the target's authentication logs (sshd/ftp) for failed and successful logins from the source IP in the incident time window.",
            "Confirm whether any login from that source succeeded, and if so which account was used.",
            "Check whether the source IP is internal or external and whether it is a known scanner or asset.",
        ],
        "response_actions": [
            "Block or rate-limit the source IP on the targeted service after analyst approval.",
            "Reset the password and review sessions of any account that logged in successfully from the source.",
            "Enable account lockout / fail2ban and prefer key-based or MFA authentication on the service.",
        ],
    },
    "DoS/DDoS": {
        "title": "Denial of service",
        "description": (
            "Traffic floods or slow-request attacks meant to exhaust a service (in CIC-IDS2017: "
            "Hulk, GoldenEye, Slowloris, SlowHTTPTest and LOIC DDoS against a web server)."
        ),
        "why_suspicious": (
            "A high rate of flows with abnormal packet timing and sizes towards one destination "
            "matches resource-exhaustion traffic rather than ordinary browsing."
        ),
        "impact": "The targeted service can become slow or unavailable for legitimate users.",
        "mitre": [
            {"id": "T1498", "name": "Network Denial of Service"},
            {"id": "T1499.002", "name": "Endpoint DoS: Service Exhaustion Flood"},
        ],
        "investigation_steps": [
            "Check the availability and response time of the destination service during the incident window.",
            "Review web server and load balancer logs for request rate, open connections and error codes.",
            "Determine whether the traffic comes from one source (DoS) or many (DDoS).",
        ],
        "response_actions": [
            "Apply rate limiting or connection limits for the source after analyst approval.",
            "Contact the upstream provider or enable DDoS protection if the volume exceeds local capacity.",
            "Tune web server timeouts (e.g. against Slowloris-style slow requests).",
        ],
    },
    "Web Attack": {
        "title": "Web application attack",
        "description": (
            "Malicious HTTP requests against a web application (in CIC-IDS2017: web login brute "
            "force, cross-site scripting and SQL injection against a DVWA server)."
        ),
        "why_suspicious": (
            "The flow statistics towards the web server match the attack traffic the model "
            "learned, which differs from normal page requests."
        ),
        "impact": (
            "Possible data theft (SQL injection), session hijacking of users (XSS) or account "
            "takeover (login brute force) on the web application."
        ),
        "mitre": [
            {"id": "T1190", "name": "Exploit Public-Facing Application"},
            {"id": "T1110", "name": "Brute Force"},
        ],
        "investigation_steps": [
            "Review the web server access logs for the source IP in the incident window: URLs, parameters and response codes.",
            "Look for SQL keywords, script tags or repeated login POSTs in the requests.",
            "Check the application database and logs for signs of successful exploitation.",
        ],
        "response_actions": [
            "Block the source IP at the WAF or reverse proxy after analyst approval.",
            "Patch or fix the vulnerable endpoint (parameterised queries, output encoding).",
            "Enable WAF rules for SQL injection and XSS on the application.",
        ],
    },
    "Port Scan": {
        "title": "Network port scan",
        "description": "Probing of many ports on a host to discover which services are open (nmap-style scans).",
        "why_suspicious": (
            "Many very short flows from one source to many destination ports, most with no "
            "payload, match service discovery rather than normal use."
        ),
        "impact": (
            "Reconnaissance: the scanner learns which services are exposed and usually prepares "
            "a follow-up attack on them."
        ),
        "mitre": [{"id": "T1046", "name": "Network Service Discovery"}],
        "investigation_steps": [
            "List which destination ports were probed and which ones answered.",
            "Check whether the source IP later produced other alerts (brute force, exploitation).",
            "Confirm whether the source is an authorised scanner (vulnerability management).",
        ],
        "response_actions": [
            "Block the source at the perimeter firewall after analyst approval if it is not authorised.",
            "Close or firewall services that do not need to be exposed.",
            "Watch the source IP and the scanned host for follow-up activity.",
        ],
    },
    "Botnet": {
        "title": "Botnet command and control",
        "description": (
            "An infected host talking to a botnet controller (in CIC-IDS2017: the Ares botnet "
            "with periodic HTTP check-ins)."
        ),
        "why_suspicious": (
            "Regular, similar-looking connections from an internal host match automated "
            "command-and-control polling."
        ),
        "impact": (
            "The internal host is likely compromised and can be used to steal data, take "
            "screenshots, run commands or attack others."
        ),
        "mitre": [
            {"id": "T1071.001", "name": "Application Layer Protocol: Web Protocols"},
            {"id": "T1105", "name": "Ingress Tool Transfer"},
        ],
        "investigation_steps": [
            "Identify the internal host and its user, and check it with the EDR/antivirus.",
            "Review the host's outbound connections and DNS queries around the incident window.",
            "Look for other internal hosts contacting the same destination.",
        ],
        "response_actions": [
            "Isolate the infected host from the network after analyst approval.",
            "Block the command-and-control destination at the proxy/firewall.",
            "Reimage the host and rotate credentials used on it.",
        ],
    },
    "Infiltration": {
        "title": "Internal infiltration",
        "description": (
            "An internal host compromised through a malicious file or exploit and then used to "
            "explore the internal network (in CIC-IDS2017: a Metasploit payload followed by an "
            "internal scan)."
        ),
        "why_suspicious": (
            "Traffic patterns from an internal host match post-compromise activity seen in the "
            "training data. This class has very few training examples, so it needs confirmation."
        ),
        "impact": (
            "An attacker has a foothold inside the network and may move laterally to other "
            "hosts."
        ),
        "mitre": [
            {"id": "T1204", "name": "User Execution"},
            {"id": "T1046", "name": "Network Service Discovery"},
            {"id": "TA0008", "name": "Lateral Movement"},
        ],
        "investigation_steps": [
            "Check the internal source host with the EDR for malicious processes and recent downloads.",
            "Review the host's connections to other internal hosts during the incident window.",
            "Confirm the alert manually: Infiltration has very few training examples (low reliability).",
        ],
        "response_actions": [
            "Isolate the host after analyst approval and preserve it for forensics.",
            "Block the external destination used for the payload, if identified.",
            "Hunt for the same indicators on other internal hosts.",
        ],
    },
}

GENERIC_PLAYBOOK: Playbook = {
    "title": "Suspicious network activity",
    "description": "Network flows classified as malicious by the detection model.",
    "why_suspicious": "The model classified these flows as malicious.",
    "impact": "Unknown: depends on the activity type, which has no specific playbook.",
    "mitre": [],
    "investigation_steps": [
        "Review the flows listed as evidence and the hosts involved.",
        "Correlate with host and application logs for the incident window.",
    ],
    "response_actions": ["Escalate to a senior analyst for triage."],
}


def playbook_for(attack_type: str) -> Playbook:
    return PLAYBOOKS.get(attack_type, GENERIC_PLAYBOOK)
