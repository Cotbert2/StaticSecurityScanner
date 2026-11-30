"""Punto de entrada de la herramienta."""

import argparse
import json
import os
from pathlib import Path

from . import pilot
from .discovery import discover_project


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="static-security-scanner",
        description="Escáner de seguridad para proyectos de microservicios.",
    )
    commands = parser.add_subparsers(dest="command")
    for name, description in (
        ("demo", "Ejecuta las tres etapas del piloto SEMMA"),
        ("validate-pilot", "Valida el CSV piloto"),
        ("explore-pilot", "Genera los gráficos del piloto"),
        ("preview-features", "Muestra la transformación TF-IDF"),
    ):
        command = commands.add_parser(name, help=description, description=description)
        command.add_argument("--input", type=Path, default=Path("data/pilot.csv"), help="CSV del piloto")
        if name in {"demo", "explore-pilot"}:
            command.add_argument("--output", type=Path, default=Path("reports/pilot"), help="Carpeta de gráficos")

    discover = commands.add_parser(
        "discover", help="Inventaría servicios candidatos y archivos fuente"
    )
    discover.add_argument("project", type=Path, nargs="?", default=Path("."))

    scan = commands.add_parser("scan", help="Analiza un proyecto con el modelo entrenado")
    scan.add_argument("project", type=Path, nargs="?", default=Path("."))
    default_model = Path(__file__).resolve().parents[2] / "models" / "scanner.joblib"
    scan.add_argument("--model", type=Path, default=Path(os.environ.get("SSC_MODEL", default_model)))
    scan.add_argument("--standards", default="owasp2025,api2023")
    scan.add_argument("--format", default="json,html")
    scan.add_argument("--output", type=Path, default=Path("reports"))

    gate = commands.add_parser("scan-pr", help="Evalúa los archivos modificados en un PR")
    gate.add_argument("project", type=Path)
    gate.add_argument("--base", required=True)
    gate.add_argument("--head", required=True)
    gate.add_argument("--model", type=Path, required=True)
    gate.add_argument("--output", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.command == "scan-pr":
        from .ci import run_gate

        try:
            raise SystemExit(run_gate(args.project, args.model, args.base, args.head, args.output))
        except OSError as error:
            parser.exit(2, f"Error al guardar el reporte: {error}\n")
    if args.command is None:
        parser.print_help()
        return

    try:
        if args.command == "discover":
            print(json.dumps(discover_project(args.project), ensure_ascii=False, indent=2))
            return

        if args.command == "scan":
            from .experiment import load_model
            from .reporting import write_reports
            from .scanning import scan as scan_project
            from .taxonomy import CATALOGS

            standards = tuple(dict.fromkeys(args.standards.lower().split(",")))
            formats = tuple(dict.fromkeys(args.format.lower().split(",")))
            if set(standards) - set(CATALOGS):
                raise ValueError("Los estándares disponibles son owasp2025 y api2023.")
            if set(formats) - {"json", "html"}:
                raise ValueError("Los formatos disponibles son json y html.")
            payload = scan_project(args.project, load_model(args.model), standards)
            paths = write_reports(payload, args.output, "analysis", formats=formats)
            print(f"Servicios candidatos: {len(payload['services'])} | "
                  f"Archivos: {payload['files_analyzed']} | Hallazgos: {len(payload['findings'])}")
            for path in paths:
                print(path)
            return

        rows = pilot.validate(args.input)
        print(f"Validación: {len(rows)} registros válidos en {args.input}")
        if args.command in {"demo", "explore-pilot"}:
            pilot.explore(rows, args.output)
            print(f"Gráficos guardados en {args.output}")
        if args.command in {"demo", "preview-features"}:
            pilot.preview_features(rows)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Error: {error}\n")
    except ModuleNotFoundError as error:
        extra = "scan" if args.command == "scan" else "semma"
        parser.exit(1, f"Falta {error.name}. Instala las dependencias con pip install -e '.[{extra}]'.\n")
