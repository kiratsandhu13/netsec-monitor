"""MITRE ATT&CK mapping for every detection rule.

Technique IDs reference ATT&CK Enterprise (https://attack.mitre.org/).
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:
    technique_id: str
    name: str
    tactic: str

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.technique_id.replace(".", "/") + "/"


MITRE_MAP: dict[str, Technique] = {
    "SSH_BRUTE_FORCE": Technique("T1110.001", "Brute Force: Password Guessing", "Credential Access"),
    "SSH_PASSWORD_SPRAY": Technique("T1110.003", "Brute Force: Password Spraying", "Credential Access"),
    "SSH_USER_ENUMERATION": Technique("T1087", "Account Discovery", "Discovery"),
    "SSH_LOGIN_AFTER_FAILURES": Technique("T1078", "Valid Accounts", "Initial Access"),
    "PORT_SCAN": Technique("T1046", "Network Service Discovery", "Discovery"),
    "PING_SWEEP": Technique("T1018", "Remote System Discovery", "Discovery"),
    "DNS_TUNNELING": Technique("T1071.004", "Application Layer Protocol: DNS", "Command and Control"),
    "DATA_EXFILTRATION": Technique("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration"),
}


def lookup(rule_id: str) -> Technique:
    return MITRE_MAP[rule_id]
