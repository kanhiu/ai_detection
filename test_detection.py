"""Inspect generated Sigma rule; not a full Sigma execution engine."""
import argparse
import json
from pathlib import Path

from validator import validate_rule


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        'rule',
        help='Duong dan YAML can kiem thu'
    )

    parser.add_argument(
        '--case',
        default=None
    )

    args = parser.parse_args()

    content = Path(args.rule).read_text(
        encoding='utf-8'
    )

    report = validate_rule(
        content,
        args.case
    )

    print(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False
        )
    )

    print(
        'CHU Y: Day la kiem dinh tinh hop le, '
        'KHONG phai thuc thi Sigma tren log.'
    )

    print(
        'Can chuyen doi Sigma sang backend phu hop '
        'va kiem thu tren log gan nhan.'
    )

    raise SystemExit(
        0 if report['valid'] else 1
    )


if __name__ == '__main__':
    main()