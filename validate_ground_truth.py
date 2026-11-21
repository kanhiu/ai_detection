
from pathlib import Path
from shutil import copy2
import yaml

from sigma.rule import SigmaRule

BASE = Path(
    "knowledge_base/sigma/sigma/rules/windows/process_creation"
)

OUTPUT = Path("evaluation/ground_truth")
OUTPUT.mkdir(parents=True, exist_ok=True)

candidates = {
    "TC01": "proc_creation_win_powershell_base64_encoded_cmd.yml",
    "TC02": "proc_creation_win_powershell_invoke_webrequest_download.yml",
    "TC04": "proc_creation_win_certutil_decode.yml",
    "TC06": "proc_creation_win_regsvr32_network_pattern.yml",
    "TC09": "proc_creation_win_whoami_all_execution.yml"
}

valid = 0
invalid = 0

for case_id, filename in candidates.items():
    path = BASE / filename

    print()
    print(case_id, "-", filename)

    if not path.exists():
        print("KHONG TIM THAY FILE")
        invalid += 1
        continue

    try:
        content = path.read_text(encoding="utf-8-sig")
        data = yaml.safe_load(content)

        if not isinstance(data, dict):
            raise ValueError("YAML khong phai object")

        required = [
            "title", "id", "status",
            "description", "logsource",
            "detection", "level"
        ]

        missing = [
            field for field in required
            if field not in data
        ]

        if missing:
            raise ValueError(
                "Thieu truong: " + ", ".join(missing)
            )

        logsource = data["logsource"]

        if (
            logsource.get("product") != "windows"
            or logsource.get("category") != "process_creation"
        ):
            raise ValueError("Nguon log khong phu hop")

        SigmaRule.from_yaml(content)

        destination = OUTPUT / f"{case_id}.yml"
        copy2(path, destination)

        print("HOP LE")
        print("Da luu:", destination)

        valid += 1

    except Exception as error:
        print("KHONG HOP LE:", error)
        invalid += 1

print()
print("TONG SO RULE:", len(candidates))
print("HOP LE:", valid)
print("KHONG HOP LE:", invalid)
