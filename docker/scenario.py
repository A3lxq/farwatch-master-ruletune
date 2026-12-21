"""
Deterministic scenario generator for farwatch-master-ruletune.

10 independent rule-writing tasks. For each task, the player sees a
small VISIBLE sample (unlabeled, mixed malicious/benign lines) to
calibrate against, then submits a single regex. The regex is scored
against a larger HIDDEN test set (same distribution, never shown) --
it must match every malicious line and no benign line in that hidden
set to pass. Ground truth lives only server-side.
"""
import random

random.seed(20261222)


def _lines_task1():
    # malicious: dport is a 5-digit ephemeral port; benign: common service ports
    benign_ports = [22, 53, 80, 443, 8080, 3306]
    lines = []
    truth = []
    for _ in range(10):
        ip = f"10.3.{random.randint(1,250)}.{random.randint(1,250)}"
        lines.append(f"ip={ip} event=connection dport={random.choice(benign_ports)}")
        truth.append(False)
    for _ in range(10):
        ip = f"203.0.113.{random.randint(1,250)}"
        lines.append(f"ip={ip} event=connection dport={random.randint(10000,65000)}")
        truth.append(True)
    return lines, truth, r"dport=[0-9]{5}"


def _lines_task2():
    benign_q = ["q=widget", "q=blue-shirt", "q=order-status", "q=contact"]
    mal_q = ["q=1%27%20OR%20%271%27%3D%271", "q=1%20UNION%20SELECT%20user%2Cpass", "q=%27--"]
    lines, truth = [], []
    for _ in range(10):
        lines.append(f"ip=10.3.0.{random.randint(1,250)} event=request query={random.choice(benign_q)}")
        truth.append(False)
    for _ in range(10):
        lines.append(f"ip=203.0.113.{random.randint(1,250)} event=request query={random.choice(mal_q)}")
        truth.append(True)
    return lines, truth, r"(?i)(%27|union)"


def _lines_task3():
    benign_ua = ["Mozilla/5.0", "curl/8.4.0", "PostmanRuntime/7.32"]
    mal_ua = ["sqlmap/1.7", "Nikto/2.5.0", "nmap-nse"]
    lines, truth = [], []
    for _ in range(10):
        lines.append(f'ip=10.3.1.{random.randint(1,250)} event=request ua="{random.choice(benign_ua)}"')
        truth.append(False)
    for _ in range(10):
        lines.append(f'ip=198.51.100.{random.randint(1,250)} event=request ua="{random.choice(mal_ua)}"')
        truth.append(True)
    return lines, truth, r"(?i)(sqlmap|nikto|nmap)"


def _lines_task4():
    lines, truth = [], []
    for _ in range(10):
        user = random.choice(["jsmith", "mrodriguez", "admin"])
        hour = random.randint(9, 17)
        lines.append(f"ip=10.3.2.{random.randint(1,250)} event=login user={user} hour={hour:02d}")
        truth.append(False)
    for _ in range(10):
        hour = random.choice(list(range(0, 9)) + list(range(18, 24)))
        lines.append(f"ip=10.3.2.{random.randint(1,250)} event=login user=admin hour={hour:02d}")
        truth.append(True)
    return lines, truth, r"(?=.*user=admin)(?=.*hour=(0[0-8]|1[89]|2[0-3]))"


def _lines_task5():
    import base64
    lines, truth = [], []
    for _ in range(10):
        val = random.choice(["42", "blue", "order-9981", "us-east-1"])
        lines.append(f"ip=10.3.3.{random.randint(1,250)} event=request param={val}")
        truth.append(False)
    for _ in range(10):
        blob = base64.b64encode(bytes(random.randint(0, 255) for _ in range(40))).decode()
        lines.append(f"ip=10.3.3.{random.randint(1,250)} event=request param={blob}")
        truth.append(True)
    return lines, truth, r"param=[A-Za-z0-9+/]{40,}"


def _lines_task6():
    lines, truth = [], []
    for _ in range(10):
        lines.append(f"ip=10.3.4.{random.randint(1,250)} event=access resource=/catalog")
        truth.append(False)
    for _ in range(10):
        lines.append(f"ip=203.0.113.{random.randint(1,250)} event=access resource=/admin")
        truth.append(True)
    return lines, truth, r"ip=203\.0\.113\."


def _lines_task7():
    lines, truth = [], []
    for _ in range(10):
        lines.append(f"ip=10.3.5.{random.randint(1,250)} event=sshauth attempts={random.randint(1,4)}")
        truth.append(False)
    for _ in range(10):
        lines.append(f"ip=198.51.100.{random.randint(1,250)} event=sshauth attempts={random.randint(5,40)}")
        truth.append(True)
    return lines, truth, r"attempts=([5-9]|[1-9][0-9]+)\b"


def _lines_task8():
    benign_names = ["report.pdf", "invoice.docx", "photo.jpg", "notes.txt"]
    mal_names = ["invoice.exe", "readme.scr", "setup.bat", "update.ps1"]
    lines, truth = [], []
    for _ in range(10):
        lines.append(f"ip=10.3.6.{random.randint(1,250)} event=fileaccess name={random.choice(benign_names)}")
        truth.append(False)
    for _ in range(10):
        lines.append(f"ip=10.3.6.{random.randint(1,250)} event=fileaccess name={random.choice(mal_names)}")
        truth.append(True)
    return lines, truth, r"\.(exe|scr|bat|ps1)$"


def _lines_task9():
    # malicious iff BOTH suspicious ip range AND 5-digit port (AND of two signals)
    lines, truth = [], []
    for _ in range(7):
        lines.append(f"ip=203.0.113.{random.randint(1,250)} event=connection dport={random.choice([22,80,443])}")
        truth.append(False)
    for _ in range(7):
        lines.append(f"ip=10.3.7.{random.randint(1,250)} event=connection dport={random.randint(10000,65000)}")
        truth.append(False)
    for _ in range(8):
        lines.append(f"ip=203.0.113.{random.randint(1,250)} event=connection dport={random.randint(10000,65000)}")
        truth.append(True)
    return lines, truth, r"(?=.*ip=203\.0\.113\.)(?=.*dport=[0-9]{5})"


def _lines_task10():
    # malicious iff ANY of: scanner UA, suspicious ip range, 5-digit port (OR of signals)
    lines, truth = [], []
    for _ in range(6):
        lines.append(f'ip=10.3.8.{random.randint(1,250)} event=request ua="Mozilla/5.0" dport=443')
        truth.append(False)
    for _ in range(6):
        lines.append(f'ip=203.0.113.{random.randint(1,250)} event=request ua="Mozilla/5.0" dport=443')
        truth.append(True)
    for _ in range(6):
        lines.append(f'ip=10.3.9.{random.randint(1,250)} event=request ua="sqlmap/1.7" dport=80')
        truth.append(True)
    for _ in range(6):
        lines.append(f'ip=10.3.9.{random.randint(1,250)} event=request ua="curl/8.4.0" dport={random.randint(10000,65000)}')
        truth.append(True)
    return lines, truth, r"(sqlmap|nikto|nmap)|ip=203\.0\.113\.|dport=[0-9]{5}"


TASKS = [
    ("Connections where the destination port is an ephemeral/suspicious 5-digit port (benign traffic only uses common service ports).", _lines_task1),
    ("Requests whose query string contains a SQL-injection-shaped payload (a URL-encoded quote or UNION).", _lines_task2),
    ("Requests made with a known scanner/attack-tool User-Agent (sqlmap, nikto, nmap).", _lines_task3),
    ("Logins by the 'admin' account outside normal business hours (09-17).", _lines_task4),
    ("Requests whose 'param' value looks like a long Base64-style blob (40+ base64 characters) rather than a normal short value.", _lines_task5),
    ("Any access event whose source IP is in the 203.0.113.0/24 range.", _lines_task6),
    ("SSH auth events with 5 or more attempts recorded.", _lines_task7),
    ("File-access events for an executable-looking file (.exe, .scr, .bat, .ps1).", _lines_task8),
    ("Connections that are BOTH from the 203.0.113.0/24 range AND to an ephemeral 5-digit port.", _lines_task9),
    ("Requests matching ANY of: a scanner User-Agent, the 203.0.113.0/24 range, or an ephemeral 5-digit port.", _lines_task10),
]


def _build_all():
    samples = {}
    hidden_lines = {}
    hidden_truth = {}
    reference_regex = {}
    for i, (desc, fn) in enumerate(TASKS, start=1):
        lines, truth, ref = fn()
        combined = list(zip(lines, truth))
        random.shuffle(combined)
        lines, truth = zip(*combined)
        split = len(lines) // 2
        samples[i] = list(lines[:split])          # visible, unlabeled
        hidden_lines[i] = list(lines[split:])      # hidden test set
        hidden_truth[i] = list(truth[split:])
        reference_regex[i] = ref
    return samples, hidden_lines, hidden_truth, reference_regex


SAMPLES, HIDDEN_LINES, HIDDEN_TRUTH, REFERENCE_REGEX = _build_all()

QUESTIONS = {i: TASKS[i - 1][0] for i in range(1, 11)}
