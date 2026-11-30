"""Descarga las copias fijadas de los datasets públicos y verifica su integridad."""

import hashlib
import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]


def verify(archive: Path, source: dict) -> None:
    digest = hashlib.sha256()
    with archive.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != source["sha256"]:
        raise ValueError(f"SHA-256 inesperado para {archive.name}.")
    with ZipFile(archive) as contents:
        with contents.open(source["label_index"]) as labels:
            if not labels.read(1):
                raise ValueError(f"Índice de etiquetas vacío en {archive.name}.")


def fetch(source: dict, output: Path) -> Path:
    target = output / source["archive"]
    if target.exists():
        verify(target, source)
        return target

    with TemporaryDirectory(dir=output) as temporary:
        staged = Path(temporary) / target.name
        with urlopen(source["url"], timeout=60) as response, staged.open("wb") as stream:
            shutil.copyfileobj(response, stream)
        verify(staged, source)
        staged.replace(target)
    return target


def main() -> None:
    manifest = ROOT / "data" / "public_sources.json"
    sources = json.loads(manifest.read_text(encoding="utf-8"))
    output = manifest.parent / "raw"
    output.mkdir(exist_ok=True)
    for source in sources:
        archive = fetch(source, output)
        print(f"Verificado {source['id']} ({source['version']}) en {archive.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
