from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent

# These are the lightweight flow features used both for offline training
# and for live inference across Raspberry Pi and VM-based deployments.
SELECTED_FEATURES = [
    "inter_arrival_time",
    "payload_length",
    "tcp_window_size",
    "stream_1_count",
    "stream_5_count",
    "stream_10_count",
    "jitter",
    "stream_jitter_1_var",
    "channel_1_count",
    "var_p",
]

FIRST_ROUND_ATTACK_SCOPE = (
    "benign",
    "tcp_flood",
    "http_flood",
    "arp_spoofing",
    "dictionary_bruteforce",
)

DATASET_GROUPS = {
    "benign": {
        "label": 0,
        "enabled": True,
        "description": "Normal lab-network traffic baseline.",
        "patterns": [
            "benign dataset/BenignTraffic*.csv",
        ],
    },
    "tcp_flood": {
        "label": 1,
        "enabled": True,
        "description": "TCP flood traffic reproducible with Linux packet tools.",
        "patterns": [
            "DOS/DoS-TCP_Flood*.csv",
            "DDoS-TCP_Flood*.csv",
        ],
    },
    "http_flood": {
        "label": 1,
        "enabled": True,
        "description": "HTTP flood traffic against a lab web service.",
        "patterns": [
            "DDoS-HTTP_Flood*.csv",
        ],
    },
    "arp_spoofing": {
        "label": 1,
        "enabled": True,
        "description": "MITM / ARP spoofing traffic on the local lab LAN.",
        "patterns": [
            "ARP Spoofing/MITM-ArpSpoofing*.csv",
        ],
    },
    "dictionary_bruteforce": {
        "label": 1,
        "enabled": True,
        "description": "Repeated authentication attempts from a Linux attacker.",
        "patterns": [
            "Brute force/DictionaryBruteForce*.csv",
        ],
    },
    "ack_fragmentation": {
        "label": 1,
        "enabled": False,
        "description": "Optional extension scenario for fragmentation-heavy floods.",
        "patterns": [
            "DDoS-ACK_Fragmentation*.csv",
        ],
    },
    "mirai_greeth_flood": {
        "label": 1,
        "enabled": False,
        "description": "Optional Mirai-style flood extension for later experiments.",
        "patterns": [
            "Mirai dataset/Mirai-greeth_flood*.csv",
        ],
    },
}

ATTACK_PROFILES = {
    "benign": {
        "display_name": "Benign",
        "impact_factor": 0.00,
    },
    "tcp_flood": {
        "display_name": "TCP Flood",
        "impact_factor": 0.85,
    },
    "http_flood": {
        "display_name": "HTTP Flood",
        "impact_factor": 0.80,
    },
    "arp_spoofing": {
        "display_name": "ARP Spoofing",
        "impact_factor": 0.90,
    },
    "dictionary_bruteforce": {
        "display_name": "Dictionary Brute Force",
        "impact_factor": 0.70,
    },
    "ack_fragmentation": {
        "display_name": "ACK Fragmentation",
        "impact_factor": 0.75,
    },
    "mirai_greeth_flood": {
        "display_name": "Mirai Greeth Flood",
        "impact_factor": 0.85,
    },
}

DEVICE_PROFILES = {
    "lab_camera": {
        "display_name": "Lab Camera Node",
        "vulnerability_weight": 0.75,
    },
    "remote_camera": {
        "display_name": "Remote Camera Node",
        "vulnerability_weight": 0.85,
    },
    "hardened_camera": {
        "display_name": "Hardened Camera Node",
        "vulnerability_weight": 0.60,
    },
    "department_workstation": {
        "display_name": "Department Workstation",
        "vulnerability_weight": 0.72,
    },
    "department_service": {
        "display_name": "Department Service Node",
        "vulnerability_weight": 0.82,
    },
    "shared_lab_server": {
        "display_name": "Shared Lab Server",
        "vulnerability_weight": 0.78,
    },
    "router_monitor": {
        "display_name": "Router Observation Point",
        "vulnerability_weight": 0.88,
    },
}

COLLEGE_DEPARTMENTS = {
    "biomedical": {
        "display_name": "Biomedical Engineering",
        "short_code": "bio",
        "vm_name": "dept-biomedical-vm",
        "container_prefix": "bio-pc",
    },
    "electrical": {
        "display_name": "Electrical Engineering",
        "short_code": "eee",
        "vm_name": "dept-electrical-vm",
        "container_prefix": "eee-pc",
    },
    "computer": {
        "display_name": "Computer Engineering",
        "short_code": "cpe",
        "vm_name": "dept-computer-vm",
        "container_prefix": "cpe-pc",
    },
    "civil": {
        "display_name": "Civil Engineering",
        "short_code": "civ",
        "vm_name": "dept-civil-vm",
        "container_prefix": "civ-pc",
    },
    "chemical": {
        "display_name": "Chemical Engineering",
        "short_code": "che",
        "vm_name": "dept-chemical-vm",
        "container_prefix": "che-pc",
    },
    "petroleum": {
        "display_name": "Petroleum Engineering",
        "short_code": "pet",
        "vm_name": "dept-petroleum-vm",
        "container_prefix": "pet-pc",
    },
    "aeronautical": {
        "display_name": "Aeronautical Engineering",
        "short_code": "aer",
        "vm_name": "dept-aeronautical-vm",
        "container_prefix": "aer-pc",
    },
    "mechanical": {
        "display_name": "Mechanical Engineering",
        "short_code": "mec",
        "vm_name": "dept-mechanical-vm",
        "container_prefix": "mec-pc",
    },
    "mechatronics": {
        "display_name": "Mechatronics Engineering",
        "short_code": "mtr",
        "vm_name": "dept-mechatronics-vm",
        "container_prefix": "mtr-pc",
    },
}

DEPARTMENT_ALIASES = {
    "biomedical": "biomedical",
    "biomedical engineering": "biomedical",
    "electrical": "electrical",
    "electrical engineering": "electrical",
    "computer": "computer",
    "computer engineering": "computer",
    "civil": "civil",
    "civil engineering": "civil",
    "chemical": "chemical",
    "chemical engineering": "chemical",
    "petroleum": "petroleum",
    "petroleum engineering": "petroleum",
    "aeronautical": "aeronautical",
    "aeronautical engineering": "aeronautical",
    "mechanical": "mechanical",
    "mechanical engineering": "mechanical",
    "mechatronics": "mechatronics",
    "mechatronics engineering": "mechatronics",
}

MONITOR_NODE_ROLES = {
    "host": "Host Dashboard",
    "router": "Router VM",
    "attacker": "Attacker VM",
    "department": "Department VM",
    "container": "Department Container",
    "sensor": "Dedicated IDS Sensor",
}

RISK_BANDS = (
    ("Low", 0.00, 0.25),
    ("Moderate", 0.25, 0.50),
    ("High", 0.50, 0.75),
    ("Critical", 0.75, 1.01),
)

SENSOR_SCRIPT_POSITION = "supporting_prototype"


def classify_risk_level(risk_score):
    clipped_score = max(0.0, min(1.0, float(risk_score)))
    for label, lower, upper in RISK_BANDS:
        if lower <= clipped_score < upper:
            return label
    return "Critical"


def normalize_department_name(department_name):
    if not department_name:
        return ""

    normalized = (
        str(department_name)
        .strip()
        .lower()
        .replace("-", " ")
        .replace("_", " ")
    )
    normalized = " ".join(normalized.split())
    return DEPARTMENT_ALIASES.get(normalized, normalized.replace(" ", "_"))


def get_department_profile(department_name):
    normalized_name = normalize_department_name(department_name)
    return COLLEGE_DEPARTMENTS.get(normalized_name)


def list_department_choices():
    return sorted(COLLEGE_DEPARTMENTS.keys())


def iter_selected_dataset_groups(include_optional=False):
    selected_names = list(FIRST_ROUND_ATTACK_SCOPE)
    if include_optional:
        selected_names.extend(
            name
            for name, config in DATASET_GROUPS.items()
            if name not in selected_names and not config.get("enabled", True)
        )
    return [(name, DATASET_GROUPS[name]) for name in selected_names]
