"""Exportación de un mismo conjunto de resultados en JSON y HTML."""

import json
from html import escape
from pathlib import Path


def write_reports(payload: dict, output: Path, stem: str) -> tuple[Path, Path]:
    """Escribe JSON y una vista HTML del mismo resultado."""
    output.mkdir(parents=True, exist_ok=True)
    json_path = output / f"{stem}.json"
    html_path = output / f"{stem}.html"
    serialized = json.dumps(payload, ensure_ascii=False, indent=2)
    title = escape(str(payload.get("title", stem)))
    html = (
        '<!doctype html>\n<html lang="es">\n<head>\n'
        f'<meta charset="utf-8"><title>{title}</title>\n'
        '<style>body{margin:2rem auto;max-width:70rem;padding:0 1rem;'
        'font-family:system-ui}pre{white-space:pre-wrap;overflow-wrap:anywhere}'
        '</style>\n</head>\n<body>\n'
        f'<h1>{title}</h1>\n<pre>{escape(serialized)}</pre>\n</body>\n</html>\n'
    )
    json_path.write_text(serialized + "\n", encoding="utf-8")
    html_path.write_text(html, encoding="utf-8")
    return json_path, html_path
