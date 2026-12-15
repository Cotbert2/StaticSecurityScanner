"""Escaneo local de fuentes y configuraciones con un modelo supervisado."""

import re
from pathlib import Path

from .artifacts import scan_units
from .discovery import discover_project
from .experiment import predict_labels, scores
from .taxonomy import API, CATALOGS, REMEDIATION

SENSITIVE = re.compile(r'password|passwd|api[_-]?key|secret|credential|private[_ -]key|authorization', re.I)


def evidence_excerpt(content):
    lines = content.splitlines()
    if any('PRIVATE KEY-----' in line for line in lines):
        return '[evidencia omitida por posible material criptográfico]'
    if len(lines) > 12:
        lines = lines[:6] + ['[… fragmento intermedio …]'] + lines[-6:]
    return '\n'.join(
        '[línea omitida por posible dato sensible]' if SENSITIVE.search(line) else line[:240]
        for line in lines
    )


def scan(project: Path, artifact: dict, standards, *, paths=None):
    inventory = discover_project(project)
    skipped = []
    units = list(scan_units(inventory, skipped, paths))
    categories = set().union(*(CATALOGS[standard] for standard in standards))
    findings = []
    for start in range(0, len(units), 128):
        batch = units[start:start + 128]
        predictions = scores(artifact, [unit.content for unit in batch])
        for unit, values in zip(batch, predictions):
            predicted = predict_labels(artifact, values)
            applicable = predicted & categories
            if unit.artifact_type != 'api':
                applicable -= set(CATALOGS[API]) - {'API8:2023'} if unit.artifact_type == 'config' else set(CATALOGS[API])
            if not applicable and 'vulnerable' not in predicted:
                continue
            severity = 'alta' if applicable & {'A01:2025', 'A05:2025', 'API1:2023', 'API2:2023', 'API10:2023'} else 'media'
            if not applicable:
                severity = 'por determinar'
            findings.append({
                'id': f'SSC-{len(findings) + 1:04}',
                'service': unit.service if unit.service is not None else '.',
                'path': unit.path,
                'location': {'start_line': unit.start_line, 'end_line': unit.end_line},
                'artifact_type': unit.artifact_type,
                'description': 'Posibles debilidades identificadas por el modelo supervisado.',
                'evidence': evidence_excerpt(unit.content),
                'categories': [
                    {'id': label, 'name': CATALOGS[standard][label], 'score': round(values[label], 4)}
                    for standard in standards for label in sorted(applicable) if label in CATALOGS[standard]
                ],
                'cwe': sorted(label for label in predicted if label.startswith('CWE-')) if applicable else [],
                'confidence': round(max(values[label] for label in (applicable or {'vulnerable'})), 4),
                'severity': severity,
                'severity_reason': (
                    'El tipo de riesgo puede afectar al acceso o a la integridad de datos.'
                    if severity == 'alta' else 'El impacto depende del contexto de despliegue y del flujo afectado.'
                ),
                'recommendations': list(dict.fromkeys(
                    REMEDIATION[label] for label in sorted(applicable) if label in REMEDIATION
                )) or ['Revisar el fragmento y confirmar el contexto antes de asignar una categoría.'],
                'status': 'requiere verificación' if applicable else 'pendiente de clasificación',
            })
    return {
        'title': 'Análisis de seguridad de microservicios',
        'project': inventory['project_root'],
        'model': artifact['name'],
        'threshold': artifact['threshold'],
        'services': inventory['candidate_services'],
        'files_analyzed': len({unit.path for unit in units}),
        'units_analyzed': len(units),
        'skipped': skipped,
        'catalogs': {
            standard: [
                {'id': label, 'name': title,
                 'status': 'incluida en el modelo' if label in artifact['models'] else 'no evaluada'}
                for label, title in catalog.items()
            ]
            for standard, catalog in CATALOGS.items() if standard in standards
        },
        'findings': findings,
    }
