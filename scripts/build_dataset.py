"""Genera el dataset reproducible del laboratorio desde la raíz."""

from pathlib import Path

from static_security_scanner.corpus import build_dataset

if __name__ == '__main__':
    path, counts = build_dataset(Path(__file__).resolve().parents[1] / 'data')
    print(path)
    print(dict(counts))
