
import argparse
import json
import re
import time
import uuid
from datetime import datetime
from pathlib import Path

import requests
import yaml

from rag_retriever import retrieve_knowledge
from validator import validate_rule

ROOT = Path(__file__).resolve().parent
MODEL = "qwen3.5:4b"
OLLAMA = "http://localhost:11434/api/generate"
MAX_REPAIRS = 3


def ask_model(prompt):
    response = requests.post(
        OLLAMA,
        json={
            "model": MODEL,
            "prompt": prompt,
            "stream": False,
            "think": False,
            "options": {
                "temperature": 0.1,
                "num_predict": 2048
            }
        },
        timeout=600
    )

    response.raise_for_status()

    answer = response.json().get(
        "response", ""
    ).strip()

    if not answer:
        raise ValueError(
            "Qwen khong tra ve noi dung."
        )

    return re.sub(
        r"^```(?:yaml|yml)?\s*|\s*```$",
        "",
        answer,
        flags=re.I
    ).strip()


def normalize(content):
    try:
        data = yaml.safe_load(content)

    except yaml.YAMLError:
        return content

    if not isinstance(data, dict):
        return content

    try:
        valid_id = (
            uuid.UUID(str(data.get("id", ""))).version == 4
        )

    except (ValueError, TypeError, AttributeError):
        valid_id = False

    if not valid_id:
        data["id"] = str(uuid.uuid4())

    data.setdefault("status", "experimental")
    data.setdefault("level", "medium")
    data.setdefault(
        "description",
        "Detects the specified suspicious behavior."
    )

    return yaml.safe_dump(
        data,
        sort_keys=False,
        allow_unicode=True,
        width=120
    )


def rag_context(query):
    results = retrieve_knowledge(
        query,
        top_k=2
    )

    if not results:
        raise RuntimeError(
            "Kho RAG khong tra ve tai lieu."
        )

    context = "\n\n".join(
        f"SOURCE: {r.get('metadata', {}).get('source', '')}\n"
        f"{r.get('document', '')}"
        for r in results
        if r.get("document")
    )

    sources = [
        r.get("metadata", {}).get("source", "")
        for r in results
    ]

    return context[:18000], sources


def instructions(query, event_id):
    return f"""
You are an expert Sigma detection engineer.

OBJECTIVE:
{query}

Generate exactly ONE valid Sigma YAML rule.

LOG SOURCE:
Windows process_creation captured by Sysmon Event ID {event_id}.

Use:
logsource:
  category: process_creation
  product: windows

Do not set service: sysmon.

REQUIRED FIELDS:
title, id, status, description,
logsource, detection, falsepositives, level.

REQUIREMENTS:
1. Use a valid UUID version 4.
2. Use status: experimental.
3. Include EventID: {event_id}.
4. Identify the executable using Image|endswith.
5. Detect the requested behavior using CommandLine.
6. Use separate selections for independent indicators.
7. Combine mandatory selections with AND.
8. Use YAML lists for alternative values.
9. Never write Python-style OR inside YAML.
10. Do not use wildcard selection conditions.
11. Do not use unsupported Sigma modifiers.
12. Do not copy reference rules verbatim.
13. Do not invent unsupported log fields.
14. Return YAML only.

For PowerShell Invoke-WebRequest downloads,
require all four groups:
- PowerShell executable
- Invoke-WebRequest or iwr command
- Temp or AppData destination
- EventID {event_id}

Example condition:
selection_image and selection_command and selection_path and selection_event

Return one complete Sigma YAML document.
"""


def score(check):
    return (
        len(check["structure"])
        + len(check["semantic"])
    )


def save(content, result, mode, case_id):
    folder = ROOT / "generated_rules" / mode

    folder.mkdir(
        parents=True,
        exist_ok=True
    )

    safe = re.sub(
        r"[^A-Za-z0-9_-]",
        "_",
        case_id
    )

    stamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    rule_file = folder / f"{safe}_{stamp}.yml"
    json_file = folder / f"{safe}_{stamp}.json"

    rule_file.write_text(
        content,
        encoding="utf-8"
    )

    result.update(
        rule_file=str(rule_file),
        result_file=str(json_file)
    )

    json_file.write_text(
        json.dumps(
            result,
            indent=2,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    print("Sigma Rule:", rule_file)
    print("Ket qua:", json_file)


def run_pipeline(
    query,
    mode="rag_repair",
    case_id="CUSTOM",
    event_id=1
):
    start = time.perf_counter()

    context, sources = (
        ("", [])
        if mode == "llm_only"
        else rag_context(query)
    )

    prompt = f"""
{instructions(query, event_id)}

REFERENCE KNOWLEDGE:
{context}
"""

    print("\n[1] SINH SIGMA RULE")

    raw = ask_model(prompt)

    initial = validate_rule(
        raw,
        case_id,
        event_id
    )

    content = normalize(raw)

    current = validate_rule(
        content,
        case_id,
        event_id
    )

    before = current.copy()

    attempts = 0
    history = []

    repair_range = (
        range(1, MAX_REPAIRS + 1)
        if mode == "rag_repair"
        else []
    )

    for attempt in repair_range:
        if current["valid"]:
            break

        errors = (
            current["structure"]
            + current["semantic"]
        )

        print(
            f"\n[2] TU SUA LOI LAN {attempt}"
        )

        for error in errors:
            print("-", error)

        repair_prompt = f"""
You are an expert Sigma detection engineer.

Regenerate the COMPLETE corrected Sigma YAML rule.

{instructions(query, event_id)}

VALIDATION ERRORS:
{chr(10).join(errors)}

PREVIOUS RULE:
{content}

REFERENCE KNOWLEDGE:
{context[:9000]}

Fix all errors.
Preserve the original detection objective.
Return ONLY corrected YAML.
"""

        candidate = normalize(
            ask_model(repair_prompt)
        )

        checked = validate_rule(
            candidate,
            case_id,
            event_id
        )

        attempts += 1

        history.append({
            "attempt": attempt,
            "errors": (
                checked["structure"]
                + checked["semantic"]
            )
        })

        if (
            checked["valid"]
            or score(checked) < score(current)
        ):
            content = candidate
            current = checked

    elapsed = round(
        time.perf_counter() - start,
        3
    )

    result = {
        "case_id": case_id,
        "query": query,
        "mode": mode,
        "model": MODEL,
        "event_id": event_id,
        "retrieved_sources": sources,
        "initial_valid": initial["valid"],
        "valid_before_repair": before["valid"],
        "valid": current["valid"],
        "repair_attempts": attempts,
        "structure_errors": current["structure"],
        "semantic_issues": current["semantic"],
        "errors": (
            current["structure"]
            + current["semantic"]
        ),
        "repair_history": history,
        "elapsed_seconds": elapsed,
        "timestamp": datetime.now().isoformat(),
        "semantic_scope": (
            "Heuristic validation for five scenarios"
        )
    }

    print("\n[3] LUU KET QUA")

    save(
        content,
        result,
        mode,
        case_id
    )

    print("\nKET QUA")
    print("Hop le:", result["valid"])
    print("So lan sua:", attempts)
    print("Thoi gian:", elapsed, "giay")

    return result


def main():
    parser = argparse.ArgumentParser()

    group = parser.add_mutually_exclusive_group()

    group.add_argument("--case")
    group.add_argument("--query")

    parser.add_argument(
        "--mode",
        choices=[
            "llm_only",
            "rag",
            "rag_repair"
        ],
        default="rag_repair"
    )

    args = parser.parse_args()

    try:
        if args.case:
            path = (
                ROOT
                / "evaluation"
                / "evaluation_cases.json"
            )

            cases = json.loads(
                path.read_text(encoding="utf-8")
            )

            case = next(
                (
                    item
                    for item in cases
                    if item.get("id") == args.case
                ),
                None
            )

            if case is None:
                raise ValueError(
                    f"Khong tim thay kich ban {args.case}"
                )

            query = case["query"]
            case_id = case["id"]
            event_id = int(
                case.get("event_id", 1)
            )

        else:
            query = (
                args.query
                or input(
                    "Nhap mo ta hanh vi: "
                ).strip()
            )

            case_id = "CUSTOM"
            event_id = 1

        if not query:
            raise ValueError(
                "Mo ta khong duoc de trong."
            )

        result = run_pipeline(
            query,
            args.mode,
            case_id,
            event_id
        )

        raise SystemExit(
            0 if result["valid"] else 1
        )

    except (
        requests.RequestException,
        ValueError,
        OSError,
        RuntimeError
    ) as exc:
        print(
            "LOI:",
            type(exc).__name__,
            exc
        )

        raise SystemExit(1)


if __name__ == "__main__":
    main()
