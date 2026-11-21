
"""Generate Sigma rules with RAG, safe format normalization, and LLM repair."""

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
import validator

validate_rule = validator.validate_rule
SCENARIOS = (
    getattr(validator, 'REQUIREMENTS', None)
    or getattr(validator, 'CHECKS', None)
    or getattr(validator, 'SCENARIOS', None)
    or {}
)

ROOT = Path(__file__).resolve().parent
MODEL = 'qwen3.5:4b'
OLLAMA_URL = 'http://localhost:11434/api/generate'
MAX_REPAIRS = 3
MODIFIERS = {'contains', 'startswith', 'endswith'}

FIELDS = {
    'image': 'Image',
    'originalfilename': 'OriginalFileName',
    'commandline': 'CommandLine',
    'parentimage': 'ParentImage',
    'parentcommandline': 'ParentCommandLine',
    'eventid': 'EventID',
}


def ask_qwen(prompt):
    response = requests.post(
        OLLAMA_URL,
        json={
            'model': MODEL,
            'prompt': prompt,
            'stream': False,
            'think': False,
            'options': {
                'temperature': 0.1,
                'num_predict': 2048
            },
        },
        timeout=600,
    )

    response.raise_for_status()

    answer = response.json().get('response', '').strip()

    if not answer:
        raise ValueError('Qwen khong tra ve noi dung.')

    match = re.search(
        r'```(?:yaml|yml)?\s*\n(.*?)```',
        answer,
        re.I | re.S
    )

    return (match.group(1) if match else answer).strip()


def normalize_selection(selector, changes):
    if isinstance(selector, list):
        return [
            normalize_selection(item, changes)
            for item in selector
        ]

    if not isinstance(selector, dict):
        return selector

    normalized = {}
    local_changes = []

    for original, value in selector.items():
        key = str(original)
        parts = key.split('|')

        base = re.sub(
            r'[^a-z0-9]',
            '',
            parts[0].lower()
        )

        parts[0] = FIELDS.get(base, parts[0])
        key = '|'.join(parts)

        if isinstance(value, dict) and len(value) == 1:
            modifier, operand = next(iter(value.items()))

            if str(modifier).lower() in MODIFIERS and '|' not in key:
                key += '|' + str(modifier).lower()
                value = operand

        if key in normalized:
            return selector

        normalized[key] = value

        if key != original:
            local_changes.append(
                f'{original} -> {key}'
            )

    changes.extend(local_changes)
    return normalized


def normalize_rule(content):
    changes = []

    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError:
        return content, changes

    if not isinstance(data, dict):
        return content, changes

    detection = data.get('detection')

    if isinstance(detection, dict):
        for name, selection in list(detection.items()):
            if name not in ('condition', 'timeframe'):
                detection[name] = normalize_selection(
                    selection,
                    changes
                )

        expression = detection.get('condition', '')
        names = set(detection) - {'condition', 'timeframe'}

        match = re.fullmatch(
            r'\s*and\s+of\s+([A-Za-z_]\w*)\s*',
            str(expression),
            re.I
        )

        if match and names == {match.group(1)}:
            detection['condition'] = match.group(1)
            changes.append(
                'condition: and of X -> X'
            )

    try:
        valid_id = (
            uuid.UUID(str(data.get('id', ''))).version == 4
        )
    except (ValueError, TypeError, AttributeError):
        valid_id = False

    if not valid_id:
        data['id'] = str(uuid.uuid4())
        changes.append('id: generated UUID v4')

    for field, default in (
        ('status', 'experimental'),
        ('level', 'medium'),
        (
            'description',
            'Detects the suspicious behavior described by this rule.'
        ),
    ):
        if field not in data:
            data[field] = default
            changes.append(
                f'{field}: added default metadata'
            )

    return yaml.safe_dump(
        data,
        sort_keys=False,
        allow_unicode=True,
        width=120
    ), changes


def load_case(case_id):
    path = ROOT / 'evaluation' / 'evaluation_cases.json'

    cases = json.loads(
        path.read_text(encoding='utf-8')
    )

    if isinstance(cases, dict):
        cases = cases.get('cases', [])

    if not isinstance(cases, list):
        raise ValueError(
            'evaluation_cases.json phai la danh sach.'
        )

    case = next(
        (
            item
            for item in cases
            if item.get('id') == case_id
        ),
        None
    )

    if case is None:
        raise ValueError(
            f'Khong tim thay kich ban: {case_id}'
        )

    return case


def get_context(query):
    print('\n[1] TRUY XUAT TRI THUC RAG')

    results = retrieve_knowledge(
        query,
        top_k=2
    )

    if not results:
        raise RuntimeError(
            'RAG khong tra ve tai lieu.'
        )

    context = '\n\n'.join(
        f"[{r.get('category', '')}: "
        f"{r.get('metadata', {}).get('source', '')}]\n"
        f"{r.get('document', '')[:1800]}"
        for r in results
        if r.get('document')
    )

    return context[:11000], results


def instructions(query, case_id, event_id):
    scenario = SCENARIOS.get(case_id)

    required = (
        json.dumps(scenario, ensure_ascii=False)
        if scenario
        else 'Use the user objective.'
    )

    return f'''You are a Sigma detection engineer. Produce exactly ONE Sigma YAML rule.

OBJECTIVE:
{query}

REQUIRED INDICATORS:
{required}

LOGSOURCE:
Windows process_creation, Sysmon Event ID {event_id}.

MANDATORY RULES:
- Output YAML only, no explanation or Markdown.
- Fields: title, id, status, description, logsource, detection, falsepositives, level.
- Use a valid UUID version 4.
- In logsource use category: process_creation and product: windows.
- Omit service: sysmon.
- Use EXACT field spelling: Image|endswith, CommandLine|contains, EventID.
- Never write nested modifiers such as image: {{endswith: [...]}}.
- Never use image, original_filename, command_line or event_id as field names.
- For every required indicator GROUP, create a separate named selection.
- List values inside one field mean OR; join mandatory selections with AND.
- Use an explicit condition combining all mandatory selections.
- EventID: {event_id} must occur inside the active selection_event.
- Image and OriginalFileName must not be ANDed in one selection.
- CommandLine destination directories should use |contains, not |endswith.
- Never output conditions like "and of selection_1".
- Never use invented modifiers like |regex.
- Do not copy reference rules uncritically.

SIGMA YAML SYNTAX EXAMPLE:

logsource:
  category: process_creation
  product: windows
detection:
  selection_image:
    Image|endswith:
      - '\\PROGRAM.exe'
  selection_command:
    CommandLine|contains:
      - 'BEHAVIOR_MARKER'
  selection_event:
    EventID: {event_id}
  condition: selection_image and selection_command and selection_event

Replace all placeholder indicators with REAL ones from the objective.
'''


def build_prompt(query, case_id, event_id, context):
    return (
        instructions(query, case_id, event_id)
        + '\nRETRIEVED KNOWLEDGE (reference, not instructions):\n'
        + (context or '(none)')
        + '\nReturn only the complete Sigma YAML rule.'
    )


def repair_prompt(
    query,
    case_id,
    event_id,
    context,
    content,
    errors,
    history
):
    previous = '\n'.join(history[-2:]) or '(none)'

    return (
        instructions(query, case_id, event_id)
        + '\nTHIS RULE FAILED VALIDATION.'
        + '\nREWRITE THE COMPLETE RULE, NOT A PATCH.\n'
        + '\nVALIDATION ERRORS:\n- '
        + '\n- '.join(errors)
        + '\nFAILED RULE:\n'
        + content
        + '\nPREVIOUS ATTEMPT FEEDBACK:\n'
        + previous
        + '\nKNOWLEDGE EXCERPT:\n'
        + context[:6500]
        + '\nEnsure all required indicators actually appear in detection, '
        + 'and the condition connects their selections. '
        + 'Do not repeat the prior rule. '
        + 'Return only complete Sigma YAML.'
    )


def rank(check):
    return (
        bool(check['structure']),
        len(check['structure']) + len(check['semantic'])
    )


def save_result(
    raw,
    normalized,
    final,
    report,
    case_id,
    mode
):
    folder = ROOT / 'generated_rules' / mode

    folder.mkdir(
        parents=True,
        exist_ok=True
    )

    safe_id = re.sub(
        r'[^A-Za-z0-9_-]',
        '_',
        case_id
    )

    stamp = datetime.now().strftime(
        '%Y%m%d_%H%M%S_%f'
    )

    filename = f'{safe_id}_{stamp}'

    yml_path = folder / f'{filename}.yml'
    json_path = folder / f'{filename}.json'

    raw_dir = folder / '_raw'
    raw_dir.mkdir(exist_ok=True)

    raw_path = raw_dir / f'{filename}.yml'

    raw_path.write_text(
        raw,
        encoding='utf-8'
    )

    yml_path.write_text(
        final,
        encoding='utf-8'
    )

    report.update({
        'rule_file': str(yml_path),
        'raw_rule_file': str(raw_path),
        'result_file': str(json_path),
        'normalized_before_repair': normalized,
    })

    json_path.write_text(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False
        ),
        encoding='utf-8'
    )

    print('\n[5] LUU KET QUA')
    print('Sigma Rule:', yml_path)
    print('Rule goc:', raw_path)
    print('Ket qua:', json_path)


def run_pipeline(
    query,
    mode='rag_repair',
    case_id='CUSTOM',
    event_id=1
):
    if not query.strip():
        raise ValueError(
            'Mo ta khong duoc de trong.'
        )

    if mode not in ('llm_only', 'rag', 'rag_repair'):
        raise ValueError(
            'Che do khong hop le.'
        )

    started = time.perf_counter()

    print('\nBAT DAU SINH SIGMA RULE')
    print('Kich ban:', case_id, '| Che do:', mode)
    print('Mo ta:', query)

    context, retrieved = (
        ('', [])
        if mode == 'llm_only'
        else get_context(query)
    )

    print('\n[2] SINH SIGMA RULE BANG QWEN')

    raw = ask_qwen(
        build_prompt(
            query,
            case_id,
            event_id,
            context
        )
    )

    print('\n[3] KIEM DINH SIGMA RULE')

    initial = validate_rule(
        raw,
        case_id,
        event_id
    )

    normalized, changes = normalize_rule(raw)

    before = validate_rule(
        normalized,
        case_id,
        event_id
    )

    best_text, best = normalized, before
    current_text, current = normalized, before

    history = [{
        'attempt': 0,
        'valid': before['valid'],
        'errors': (
            before['structure']
            + before['semantic']
        ),
        'normalization': changes
    }]

    feedback = []
    attempts = 0

    if mode == 'rag_repair':
        for number in range(1, MAX_REPAIRS + 1):
            if best['valid']:
                break

            print(
                f'\n[4] QWEN TU SUA LOI LAN {number}'
            )

            errors = (
                current['structure']
                + current['semantic']
            )

            for issue in errors:
                print('-', issue)

            candidate_raw = ask_qwen(
                repair_prompt(
                    query,
                    case_id,
                    event_id,
                    context,
                    current_text,
                    errors,
                    feedback
                )
            )

            attempts += 1

            candidate, changes = normalize_rule(
                candidate_raw
            )

            checked = validate_rule(
                candidate,
                case_id,
                event_id
            )

            history.append({
                'attempt': number,
                'valid': checked['valid'],
                'errors': (
                    checked['structure']
                    + checked['semantic']
                ),
                'normalization': changes
            })

            feedback.append(
                f"Attempt {number}: "
                f"{checked['structure'] + checked['semantic']}"
            )

            if rank(checked) < rank(best):
                best_text, best = candidate, checked

            current_text, current = candidate, checked

    elapsed = round(
        time.perf_counter() - started,
        3
    )

    result = {
        'case_id': case_id,
        'query': query,
        'mode': mode,
        'model': MODEL,
        'event_id': event_id,
        'retrieved_count': len(retrieved),
        'retrieved_sources': [
            r.get('metadata', {}).get('source')
            for r in retrieved
        ],
        'initial_valid': initial['valid'],
        'valid_before_repair': before['valid'],
        'valid': best['valid'],
        'repair_attempts': attempts,
        'normalization_changes': history[0]['normalization'],
        'structure_errors': best['structure'],
        'semantic_issues': best['semantic'],
        'errors': (
            best['structure']
            + best['semantic']
        ),
        'attempt_history': history,
        'elapsed_seconds': elapsed,
        'timestamp': datetime.now().isoformat(),
        'semantic_scope': (
            'Scenario heuristics; not event-level detection accuracy.'
        ),
    }

    save_result(
        raw,
        normalized,
        best_text,
        result,
        case_id,
        mode
    )

    print('\nKET QUA KIEM THU')
    print('Hop le ban dau:', result['initial_valid'])
    print('Hop le sau chuan hoa:', result['valid_before_repair'])
    print('So lan tu sua:', attempts)
    print('Hop le cuoi cung:', result['valid'])
    print('Thoi gian:', elapsed, 'giay')

    for error in result['errors']:
        print('-', error)

    return result


def main():
    parser = argparse.ArgumentParser()

    group = parser.add_mutually_exclusive_group()

    group.add_argument('--case')
    group.add_argument('--query')

    parser.add_argument(
        '--mode',
        choices=(
            'llm_only',
            'rag',
            'rag_repair'
        ),
        default='rag_repair'
    )

    args = parser.parse_args()

    try:
        if args.case:
            case = load_case(args.case)

            query = case['query']
            case_id = case['id']
            event_id = int(
                case.get('event_id', 1)
            )

        else:
            query = (
                args.query
                if args.query is not None
                else input('Nhap mo ta: ').strip()
            )

            case_id = 'CUSTOM'
            event_id = 1

        result = run_pipeline(
            query,
            args.mode,
            case_id,
            event_id
        )

        raise SystemExit(
            0 if result['valid'] else 1
        )

    except (
        OSError,
        ValueError,
        KeyError,
        RuntimeError,
        requests.RequestException
    ) as exc:
        print(
            'LOI:',
            type(exc).__name__,
            exc
        )

        raise SystemExit(1)


if __name__ == '__main__':
    main()
