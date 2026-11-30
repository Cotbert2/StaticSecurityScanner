"""Prepara copias locales de las revisiones externas reservadas para Assess."""

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def git(*args, cwd):
    return subprocess.check_output(['git', *args], cwd=cwd, text=True).strip()


def main():
    manifest = ROOT / 'data' / 'assessment_projects.json'
    projects = json.loads(manifest.read_text(encoding='utf-8'))
    output = ROOT / 'reports' / 'assessment-repos'
    output.mkdir(parents=True, exist_ok=True)
    for project in projects:
        target = output / project['name']
        if not target.exists():
            target.mkdir()
            git('init', '-q', cwd=target)
        if not (target / '.git').is_dir():
            raise ValueError(f'La ruta no es un repositorio Git: {target}')
        if git('status', '--porcelain', cwd=target):
            raise ValueError(f'Hay cambios locales en {target}.')
        current = subprocess.run(['git', 'rev-parse', '--verify', 'HEAD'],
                                 cwd=target, text=True, capture_output=True)
        if current.stdout.strip() != project['revision']:
            git('fetch', '--depth', '1', project['repository'], project['revision'], cwd=target)
            git('checkout', '--detach', 'FETCH_HEAD', cwd=target)
        if git('rev-parse', 'HEAD', cwd=target) != project['revision']:
            raise ValueError(f'Revisión incorrecta en {target}.')
        print(f"{project['name']} · {project['revision']}")


if __name__ == '__main__':
    main()
