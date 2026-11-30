"""Exportación de un conjunto de resultados en JSON y HTML."""

import json
from html import escape
from pathlib import Path


def render_findings(payload):
    groups = {}
    for finding in payload['findings']:
        groups.setdefault(finding['service'], []).append(finding)
    sections = [
        f"<p>Proyecto: {escape(payload['project'])} · Modelo: {escape(payload['model'])} · "
        f"Archivos: {payload['files_analyzed']} · Hallazgos: {len(payload['findings'])}</p>"
    ]
    for service, findings in sorted(groups.items()):
        sections.append(f'<section><h2>Servicio {escape(service)}</h2>')
        for finding in findings:
            location = finding['location']
            tags = ', '.join(category['id'] for category in finding['categories']) or 'Pendiente'
            reasons = ''.join(f'<li>{escape(item)}</li>' for item in finding['recommendations'])
            sections.append(
                f"<article><h3>{escape(finding['id'])} · {escape(tags)}</h3>"
                f"<p>{escape(finding['path'])}, líneas {location['start_line']}–{location['end_line']}</p>"
                f"<p>{escape(finding['description'])} {escape(finding['status'])}.</p>"
                f"<p>Confianza: {finding['confidence']:.4f} · Severidad: {escape(finding['severity'])}. "
                f"{escape(finding['severity_reason'])}</p>"
                f"<p>CWE: {escape(', '.join(finding['cwe']) or 'Pendiente')}</p>"
                f"<pre>{escape(finding['evidence'])}</pre><ul>{reasons}</ul></article>"
            )
        sections.append('</section>')
    sections.append('<h2>Cobertura de categorías</h2><ul>')
    sections.extend(
        f"<li>{escape(item['id'])} · {escape(item['name'])} · {escape(item['status'])}</li>"
        for catalog in payload['catalogs'].values() for item in catalog
    )
    sections.append('</ul>')
    return '\n'.join(sections)


def write_reports(payload: dict, output: Path, stem: str, formats=('json', 'html')) -> tuple[Path, ...]:
    """Escribe las representaciones seleccionadas del mismo resultado."""
    output.mkdir(parents=True, exist_ok=True)
    paths = []
    serialized = json.dumps(payload, ensure_ascii=False, indent=2)
    if 'json' in formats:
        path = output / f'{stem}.json'
        path.write_text(serialized + '\n', encoding='utf-8')
        paths.append(path)
    if 'html' in formats:
        path = output / f'{stem}.html'
        title = escape(str(payload.get('title', stem)))
        body = render_findings(payload) if 'findings' in payload else f'<pre>{escape(serialized)}</pre>'
        document = (
            '<!doctype html>\n<html lang="es">\n<head>\n'
            f'<meta charset="utf-8"><title>{title}</title>\n'
            '<style>body{margin:2rem auto;max-width:70rem;padding:0 1rem;font-family:system-ui}'
            'pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f5f8;padding:1rem}'
            'article{border-top:1px solid #d0d6df;padding-block:.75rem}</style>\n'
            f'</head>\n<body><h1>{title}</h1>\n{body}\n</body>\n</html>\n'
        )
        path.write_text(document, encoding='utf-8')
        paths.append(path)
    return tuple(paths)
