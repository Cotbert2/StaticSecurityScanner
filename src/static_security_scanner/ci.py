"""Control de seguridad para cambios de un Pull Request."""

import re
import subprocess
from pathlib import Path

from .reporting import write_reports

BLOCKING_CATEGORIES = frozenset({'A01:2025', 'A05:2025', 'API1:2023', 'API2:2023', 'API10:2023'})
BLOCKING_SCORE = 0.80
COMMIT = re.compile(r'[a-f0-9]{40}')


def run_gate(project: Path, model_path: Path, base: str, head: str, output: Path) -> int:
    report = {'commit': head, 'base': base, 'findings': [], 'blocking_count': 0,
              'blocking_threshold': BLOCKING_SCORE}
    try:
        from .experiment import load_model
        from .scanning import scan
        from .taxonomy import API, WEB

        if not COMMIT.fullmatch(base) or not COMMIT.fullmatch(head):
            raise ValueError('Se requieren SHA completos de la base y del commit analizado.')
        checkout = subprocess.check_output(
            ['git', 'rev-parse', 'HEAD'], cwd=project, text=True, timeout=30
        ).strip()
        if checkout != head:
            raise ValueError('El checkout no corresponde al commit analizado.')
        changes = subprocess.check_output(
            ['git', 'diff', '--no-ext-diff', '--name-only', '-z', '--diff-filter=ACMRT',
             base, head, '--'], cwd=project, timeout=60
        )
        paths = {part.decode('utf-8') for part in changes.split(b'\0') if part}
        report['changed_files'] = sorted(paths)
        artifact = load_model(model_path)
        report.update(scan(project, artifact, (WEB, API), paths=paths))
        if report['skipped']:
            raise ValueError('Una o más unidades cambiadas no pudieron analizarse.')
        for finding in report['findings']:
            finding['blocking'] = any(
                item['id'] in BLOCKING_CATEGORIES and item['score'] >= BLOCKING_SCORE
                for item in finding['categories']
            )
        report['blocking_count'] = sum(item['blocking'] for item in report['findings'])
        code = int(report['blocking_count'] > 0)
        report['result'] = 'blocked' if code else 'passed'
    except Exception as error:
        report['result'] = 'error'
        report['error'] = type(error).__name__
        code = 2
    write_reports(report, output, 'analysis', formats=('json',))
    print(f"Resultado: {report['result']} | Hallazgos bloqueantes: {report['blocking_count']}")
    return code
