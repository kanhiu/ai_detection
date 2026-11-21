
import argparse
import json
import re
import uuid
from pathlib import Path

import yaml
from sigma.rule import SigmaRule
from sigma.validation import SigmaValidator
from sigma.validators.sigmahq import validators

CHECKS = {
    "TC01": {
        "image": ["powershell.exe", "pwsh.exe"],
        "command": ["-enc", "-encodedcommand", "frombase64string"]
    },
    "TC02": {
        "image": ["powershell.exe", "pwsh.exe", "powershell_ise.exe"],
        "command": ["invoke-webrequest", "iwr ", "wget ", "curl "],
        "path": [
            "\\temp\\", "\\appdata\\",
            "$env:temp", "$env:appdata",
            "%temp%", "%appdata%"
        ]
    },
    "TC04": {
        "image": ["certutil.exe"],
        "command": ["-decode", "-decodehex", "/decode", "/decodehex"]
    },
    "TC06": {
        "image": ["regsvr32.exe"],
        "command": ["/i:", "/i "],
        "url": ["http://", "https://", "ftp://"]
    },
    "TC09": {
        "image": ["whoami.exe"],
        "command": ["/all"]
    }
}

VALIDATOR_NAMES = (
    "sigmahq_identifier",
    "sigmahq_status",
    "sigmahq_level_existence"
)


def fields(selection):
    if isinstance(selection, list):
        return [
            entry
            for part in selection
            for entry in fields(part)
        ]

    if not isinstance(selection, dict):
        return []

    output = []

    for key, value in selection.items():
        values = value if isinstance(value, list) else [value]

        for item in values:
            if isinstance(item, (str, int, float)):
                output.append(
                    (str(key).lower(), str(item).lower())
                )

    return output


def validate_semantics(data, case_id, event_id):
    requirements = CHECKS.get(case_id)

    if not requirements:
        return []

    errors = []
    logsource = data.get("logsource") or {}

    if (
        logsource.get("product") != "windows"
        or logsource.get("category") != "process_creation"
    ):
        errors.append(
            "Logsource phai la windows/process_creation."
        )

    detection = data.get("detection") or {}

    selections = {
        key: value
        for key, value in detection.items()
        if key not in ("condition", "timeframe")
    }

    condition = detection.get("condition", "")

    names = (
        re.split(r"\s+and\s+", condition.strip(), flags=re.I)
        if isinstance(condition, str)
        else []
    )

    if not names or any(name not in selections for name in names):
        return errors + [
            "Condition phai la AND giua cac selection co ten."
        ]

    active = {
        name: fields(selections[name])
        for name in names
    }

    flat = [
        item
        for entries in active.values()
        for item in entries
    ]

    event_fields = [
        (key, value)
        for key, value in flat
        if key.split("|")[0] == "eventid"
    ]

    if not any(
        value == str(event_id)
        for _, value in event_fields
    ):
        errors.append(
            f"Thieu EventID: {event_id}."
        )

    for label, terms in requirements.items():
        target = (
            ("image", "originalfilename")
            if label == "image"
            else ("commandline",)
        )

        matching = [
            value
            for key, value in flat
            if key.split("|")[0] in target
        ]

        if not any(
            term in value
            for term in terms
            for value in matching
        ):
            errors.append(
                f"Thieu dau hieu {label}: {terms}."
            )

    for name in names:
        if isinstance(selections[name], list):
            errors.append(
                f"Selection {name} la danh sach OR; "
                "can tach dieu kien bat buoc."
            )

    return errors


def validate_rule(content, case_id=None, event_id=1):
    errors = []
    semantic = []

    try:
        data = yaml.safe_load(content)

    except yaml.YAMLError as exc:
        return {
            "structure": [f"YAML: {exc}"],
            "semantic": [],
            "valid": False
        }

    if not isinstance(data, dict):
        return {
            "structure": ["YAML phai la mapping."],
            "semantic": [],
            "valid": False
        }

    required = (
        "title", "id", "status", "description",
        "logsource", "detection", "level"
    )

    errors.extend(
        f"Thieu truong {key}"
        for key in required
        if key not in data
    )

    if errors:
        return {
            "structure": errors,
            "semantic": [],
            "valid": False
        }

    try:
        if uuid.UUID(str(data["id"])).version != 4:
            errors.append("ID khong phai UUID v4.")

    except (ValueError, TypeError, AttributeError):
        errors.append("ID khong hop le.")

    try:
        rule = SigmaRule.from_yaml(content)

        checker = SigmaValidator(
            validators=[
                validators[name]
                for name in VALIDATOR_NAMES
            ]
        )

        issues = (
            checker.validate_rule(rule)
            + checker.finalize()
        )

        errors.extend(
            str(issue)
            for issue in issues
            if issue.severity.name.lower()
            in ("high", "critical", "medium")
        )

    except Exception as exc:
        errors.append(
            f"pySigma: {type(exc).__name__}: {exc}"
        )

    if not errors:
        semantic = validate_semantics(
            data, case_id, event_id
        )

    return {
        "structure": errors,
        "semantic": semantic,
        "valid": not errors and not semantic
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("rule")
    parser.add_argument("--case")
    parser.add_argument("--event-id", type=int, default=1)

    args = parser.parse_args()

    content = Path(args.rule).read_text(
        encoding="utf-8"
    )

    result = validate_rule(
        content,
        args.case,
        args.event_id
    )

    print(
        json.dumps(
            result,
            indent=2,
            ensure_ascii=False
        )
    )

    raise SystemExit(
        0 if result["valid"] else 1
    )


if __name__ == "__main__":
    main()
