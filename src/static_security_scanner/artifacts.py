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
