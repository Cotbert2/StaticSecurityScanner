"""Prueba de integración de los casos controlados reservados."""

from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from .scanning import scan
from .taxonomy import API, WEB


def evaluate_projects(model, cases):
    """Contrasta los reportes del escáner con las etiquetas de proyectos reservados."""
    with TemporaryDirectory() as temporary:
        base = Path(temporary)
        references = {}
        for row in cases:
            project = base / row['source_project']
            relative = row['source_path']
            path = project / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(row['content'], encoding='utf-8')
            if row['language'] in {'Java', 'Python'}:
                marker = 'pom.xml' if row['language'] == 'Java' else 'pyproject.toml'
                (project / marker).touch()
            references.setdefault(row['source_project'], {})[relative] = row

        comparisons = []
        for project, rows in sorted(references.items()):
            payload = scan(base / project, model, (WEB, API))
            found = {}
            for item in payload['findings']:
                tags = {tag['id'] for tag in item['categories']}
                found.setdefault(item['path'], set()).update(tags)
            for path, case in rows.items():
                expected = set(
                    filter(None, (case['owasp_web_ids'] + '|' + case['owasp_api_ids']).split('|'))
                )
                predicted = found.get(path, set())
                comparisons.append({
                    'project': project, 'path': path, 'expected': sorted(expected),
                    'predicted': sorted(predicted), 'true_positives': sorted(expected & predicted),
                    'false_positives': sorted(predicted - expected),
                    'false_negatives': sorted(expected - predicted),
                })
        covered = Counter(label for row in comparisons for label in row['true_positives'])
        return {'projects': sorted(references), 'confirmed_categories': dict(sorted(covered.items())),
                'comparisons': comparisons}


def evaluate_external(model, project_dir, manifest, output):
    """Mide el recorrido del escáner. Los repositorios externos carecen de etiquetas exhaustivas."""
    import json
    import subprocess

    from .reporting import write_reports

    summaries = []
    for reference in json.loads(manifest.read_text(encoding='utf-8')):
        project = project_dir / reference['name']
        revision = subprocess.check_output(
            ['git', 'rev-parse', 'HEAD'], cwd=project, text=True
        ).strip()
        status = subprocess.check_output(
            ['git', 'status', '--porcelain'], cwd=project, text=True
        )
        if revision != reference['revision'] or status.strip():
            raise ValueError(f"La copia de {reference['name']} difiere de la revisión reservada.")
        payload = scan(project, model, (WEB, API))
        write_reports(payload, output, reference['name'])
        summaries.append({
            'project': reference['name'], 'revision': revision,
            'candidates': len(payload['services']), 'files': payload['files_analyzed'],
            'units': payload['units_analyzed'], 'alerts': len(payload['findings']),
            'categorized': sum(bool(item['categories']) for item in payload['findings']),
        })
    return summaries
