
from pathlib import Path
import yaml

SOURCE = Path("knowledge_base/sigma/sigma/rules")

keywords = {
    "TC01": ["encodedcommand", "encoded command", "encoded powershell"],
    "TC02": ["invoke-webrequest"],
    "TC03": ["cmd.exe", "command shell"],
    "TC04": ["certutil", "decode"],
    "TC05": ["rundll32"],
    "TC06": ["regsvr32"],
    "TC07": ["vssadmin", "shadow copy"],
    "TC08": ["schtasks", "scheduled task"],
    "TC09": ["whoami"],
    "TC10": ["net user", "account enumeration"]
}

rules = []

for path in SOURCE.rglob("*.yml"):
    try:
        data = yaml.safe_load(
            path.read_text(encoding="utf-8-sig")
        )
    except (OSError, yaml.YAMLError, UnicodeError):
        continue

    if not isinstance(data, dict):
        continue

    logsource = data.get("logsource", {})

    if not isinstance(logsource, dict):
        continue

    if (
        logsource.get("product") != "windows"
        or logsource.get("category") != "process_creation"
    ):
        continue

    title = str(data.get("title", ""))
    description = str(data.get("description", ""))

    search_text = (title + " " + description).lower()

    rules.append((path, title, search_text))

for case_id, terms in keywords.items():
    matches = [
        (path, title)
        for path, title, search_text in rules
        if any(term in search_text for term in terms)
    ]

    print()
    print(case_id, "- So rule ung vien:", len(matches))

    for path, title in matches[:5]:
        print(" ", title)
        print(" ", path)
