
from pathlib import Path
import yaml

from generate_rag_rule import (
    repair_rule,
    validate_rule,
    normalize_rule
)

# ==========================================
# 1. DOC SIGMA RULE GOC
# ==========================================

RULE_PATH = Path("generated_rules/rag_01.yml")

if not RULE_PATH.exists():
    raise FileNotFoundError(
        "Khong tim thay generated_rules/rag_01.yml"
    )

original = RULE_PATH.read_text(encoding="utf-8")

data = yaml.safe_load(original)

if not isinstance(data, dict):
    raise ValueError("Sigma Rule goc khong hop le.")

# ==========================================
# 2. TAO RULE CO LOI CAU TRUC
# ==========================================

data.pop("detection", None)

content = yaml.safe_dump(
    data,
    allow_unicode=True,
    sort_keys=False
)

print("=== KIEM THU TU SUA SIGMA RULE ===")
print("Loi kiem thu: Thieu truong detection")

# ==========================================
# 3. KIEM DINH RULE BAN DAU
# ==========================================

errors = validate_rule(content)

print("\nSO LOI BAN DAU:", len(errors))

for error in errors:
    print("-", error)

if not errors:
    raise ValueError(
        "Khong tao duoc loi kiem thu."
    )

# ==========================================
# 4. QWEN TU SUA LOI TOI DA 3 LAN
# ==========================================

MAX_ATTEMPTS = 3
success = False

for attempt in range(1, MAX_ATTEMPTS + 1):

    
    print("LAN SUA LOI:", attempt)
    

    # Bo sung huong dan rieng cho loi regex
    repair_errors = list(errors)

    repair_errors.append(
        "IMPORTANT: The installed pySigma does not "
        "support the regex modifier. Do NOT use "
        "regex or any unsupported modifier. "
        "Use standard Sigma modifiers such as "
        "contains, startswith, endswith or all "
        "when appropriate. Preserve the detection "
        "objective and return valid Sigma YAML."
    )

    previous_content = content

    repaired = repair_rule(
        content,
        repair_errors,
        "SigmaHQ rules, Sysmon documentation "
        "and valid Sigma detection syntax.",
        attempt
    )

    if repaired == previous_content:
        print("Qwen khong tao ra ban sua moi.")
        print("Dung kiem thu de tranh lap lai vo ich.")
        break

    # Chuan hoa rule sau khi Qwen sua
    try:
        content = normalize_rule(repaired)

    except Exception as error:
        errors = [
            f"Loi chuan hoa: {type(error).__name__}: {error}"
        ]

        print("LOI CHUAN HOA:", error)
        continue

    # Kiem dinh lai
    errors = validate_rule(content)

    print("\nSO LOI SAU SUA:", len(errors))

    for error in errors:
        print("-", error)

    if not errors:
        success = True
        break

# ==========================================
# 5. KIEM TRA KET QUA CUOI CUNG
# ==========================================

print("KET QUA KIEM THU")
if success:
    result = yaml.safe_load(content)

    print("Co detection:", "detection" in result)
    print("Tieu de:", result.get("title"))
    print("ID:", result.get("id"))

    print("\nKET LUAN: QWEN SUA LOI THANH CONG")

else:
    print("KET LUAN: CHUA SUA DUOC HOAN TOAN")
    print("So loi con lai:", len(errors))

    for error in errors:
        print("-", error)

print("\nFile rag_01.yml goc khong bi thay doi.")
