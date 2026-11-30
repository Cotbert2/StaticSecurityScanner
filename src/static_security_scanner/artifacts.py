"""Contrato de entrada para las unidades de análisis que consumirá el modelo."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AnalysisUnit:
    path: str
    service: str | None
    artifact_type: str
    content: str
    start_line: int | None = None
    end_line: int | None = None


def source_units(inventory):
    """Lee cada archivo del inventario como una unidad preliminar."""
    root = Path(inventory["project_root"])
    for record in inventory["source_files"]:
        path = root / record["path"]
        content = path.read_text(encoding="utf-8")
        if content.strip():
            yield AnalysisUnit(
                path=record["path"],
                service=record["candidate_service"],
                artifact_type="source",
                content=content,
                start_line=1,
                end_line=len(content.splitlines()),
            )


API_SOURCE = (
    '@getmapping', '@postmapping', '@putmapping', '@deletemapping', '@patchmapping',
    '@requestmapping', '@path(', '@app.route(', '@router.', '@app.get(', '@app.post(',
    '@app.put(', '@app.delete(', '@app.patch(', 'doGet(', 'doPost(', '@controller(', '@get(', '@post(', '@patch(',
    '@put(', '@delete(', '@all(',
)


def scan_units(inventory, skipped, paths=None):
    """Extrae ventanas de código manteniendo las líneas del archivo original."""
    root = Path(inventory["project_root"])
    sources = [
        record for record in inventory["source_files"]
        if record["language"] in {"Java", "Python", "TypeScript"}
    ]
    records = [(record, 'source') for record in sources]
    records += [(record, 'config') for record in inventory["configuration_files"]]
    for record, kind in records:
        relative = record["path"]
        if paths is not None and relative not in paths:
            continue
        path = root / relative
        try:
            if path.stat().st_size > 1024 * 1024:
                skipped.append({"path": relative, "reason": "archivo mayor a 1 MiB"})
                continue
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            skipped.append({"path": relative, "reason": "archivo ilegible como UTF-8"})
            continue
        lower = content.lower()
        if path.stem.lower().startswith(('openapi', 'swagger')) or (
            kind == 'source' and any(marker.lower() in lower for marker in API_SOURCE)
        ):
            kind = 'api'
        lines = content.splitlines()
        for start in range(0, len(lines), 100):
            end = min(start + 120, len(lines))
            text = '\n'.join(lines[start:end])
            if text.strip():
                yield AnalysisUnit(relative, record["candidate_service"], kind, text, start + 1, end)
            if end == len(lines):
                break
