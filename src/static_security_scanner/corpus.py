"""Sample del laboratorio. Trabaja con código fuente y etiquetas de procedencia conocida."""

import csv
import io
import json
import random
import re
from collections import Counter
from pathlib import Path
from zipfile import ZipFile

TARGETS = {
    '22': 'A01:2025', '89': 'A05:2025', '79': 'A05:2025',
    '327': 'A04:2025', '328': 'A04:2025', '330': 'A04:2025',
    '502': 'A08:2025', '396': 'A10:2025',
}
FIELDS = [
    'id', 'source_project', 'family', 'source_ref', 'source_path', 'language',
    'artifact_type', 'content', 'is_vulnerable', 'cwe_ids', 'owasp_web_ids',
    'owasp_api_ids', 'justification', 'split',
]


def record(case, project, family, reference, path, language, kind, content, cwe,
           vulnerable, web, api, reason, split='train'):
    return dict(zip(FIELDS, (
        case, project, family, reference, path, language, kind, content,
        int(vulnerable), f'CWE-{cwe}' if vulnerable else '',
        web if vulnerable else '', api if vulnerable else '', reason, split,
    )))


def benchmark_rows(source, archive):
    rng = random.Random(42)
    project = source['id']
    extension = '.java' if source['language'] == 'Java' else '.py'
    cases = {
        Path(name).stem: name for name in archive.namelist()
        if '/testcode/BenchmarkTest' in name and name.endswith(extension)
    }
    labels = csv.reader(io.StringIO(archive.read(source['label_index']).decode('utf-8-sig')))
    groups = {}
    for row in labels:
        if not row or row[0].startswith('#'):
            continue
        case, _, truth, cwe = (value.strip() for value in row[:4])
        if cwe in TARGETS and case in cases:
            groups.setdefault((cwe, truth), []).append(case)
    for (cwe, truth), candidates in sorted(groups.items()):
        vulnerable = truth == 'true'
        # Limita cada grupo sin desbalancear la categoría cuando hay pocos casos.
        size = min(48, len(candidates), len(groups.get((cwe, 'false' if vulnerable else 'true'), ())))
        for case in sorted(rng.sample(sorted(candidates), size)):
            path = cases[case]
            content = archive.read(path).decode('utf-8-sig')
            yield record(
                f'{project}-{case}', project, f'{project}-CWE-{cwe}', source['revision'],
                path, source['language'], 'source', content, cwe, vulnerable, TARGETS[cwe], '',
                f'El índice oficial marca el caso como {"positivo" if vulnerable else "negativo"} para CWE-{cwe}.',
            )


def juliet_rows(source, archive):
    candidates = sorted(
        name for name in archive.namelist() if '/CWE396_' in name and name.endswith('.java')
    )
    # Métodos completos de archivos simples. Cada par conserva su familia.
    methods = re.compile(
        r'^ {4}(?:public|private) void (?P<method>bad|good1)\(\)[^\n]*\n'
        r' {4}\{.*?^ {4}\}', re.M | re.S,
    )
    for path in candidates[:30]:
        text = archive.read(path).decode('utf-8').replace('\r\n', '\n')
        found = {m['method']: m for m in methods.finditer(text)}
        if set(found) != {'bad', 'good1'}:
            continue
        for name, match in sorted(found.items()):
            start = text.count('\n', 0, match.start()) + 1
            end = start + match[0].count('\n')
            vulnerable = name == 'bad'
            yield record(
                f'juliet-{Path(path).stem}-{name}', source['id'], 'juliet-CWE-396',
                source['source'], f'{path}:{start}-{end}', 'Java', 'source',
                match[0], '396', vulnerable, TARGETS['396'], '',
                'El método de Juliet captura una excepción genérica.' if vulnerable
                else 'La variante de referencia captura la excepción específica.',
            )


def read_dataset(path):
    with path.open(encoding='utf-8', newline='') as stream:
        return list(csv.DictReader(stream))


def check_dataset(rows):
    if len(rows) < 500 or sum(str(row['is_vulnerable']) == '0' for row in rows) < 100:
        raise ValueError('El dataset debe contener 500 registros y 100 negativos como mínimo.')
    if len({row['id'] for row in rows}) != len(rows):
        raise ValueError('Hay identificadores duplicados.')
    assignments = {}
    for row in rows:
        if row['split'] not in {'train', 'validation', 'test'}:
            raise ValueError(f"Partición inválida en {row['id']}.")
        truth = str(row['is_vulnerable'])
        if truth not in {'0', '1'}:
            raise ValueError(f"Etiqueta binaria inválida en {row['id']}.")
        if (truth == '1') != bool(row['cwe_ids']):
            raise ValueError(f"Etiqueta CWE inconsistente en {row['id']}.")
        if not all(row[field].strip() for field in ('content', 'source_ref', 'justification')):
            raise ValueError(f"Falta contenido o trazabilidad en {row['id']}.")
        for field in ('source_project', 'family'):
            key = (field, row[field])
            if assignments.setdefault(key, row['split']) != row['split']:
                raise ValueError(f'{row[field]} aparece en más de una partición.')
    for split in ('train', 'validation', 'test'):
        if {str(r['is_vulnerable']) for r in rows if r['split'] == split} != {'0', '1'}:
            raise ValueError(f'La partición {split} requiere ambas clases.')


def build_dataset(data_dir):
    from .controlled import controlled_rows
    from .features import clean_content

    sources = json.loads((data_dir / 'public_sources.json').read_text(encoding='utf-8'))
    rows = list(controlled_rows())
    for source in sources:
        with ZipFile(data_dir / 'raw' / source['archive']) as archive:
            importer = juliet_rows if source['id'] == 'nist-juliet-java' else benchmark_rows
            rows.extend(importer(source, archive))
    for item in read_dataset(data_dir / 'pilot.csv'):
        rows.append(dict(item, family='existing-pilot', split='train',
                         source_project='pilot-' + item['source_project'],
                         justification='Ejemplo controlado del piloto.'))
    # Prioriza la evidencia de los proyectos reservados ante copias textuales.
    rows.sort(key=lambda row: {'test': 0, 'validation': 1, 'train': 2}[row['split']])
    unique = {}
    for row in rows:
        key = (row['language'], re.sub(r'\s+', '', clean_content(row['content'])))
        unique.setdefault(key, row)
    rows = list(unique.values())
    check_dataset(rows)
    path = data_dir / 'dataset.csv'
    with path.open('w', encoding='utf-8', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return path, Counter(row['split'] for row in rows)
