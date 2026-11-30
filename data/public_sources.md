# Fuentes públicas para el dataset

Ejecuta desde la raíz del repositorio:

```bash
python3 scripts/fetch_public_datasets.py
```

El comando descarga los ZIP a `data/raw/` o verifica las copias existentes.
El [manifiesto](public_sources.json) fija la revisión, URL, SHA-256 y ubicación
del índice de etiquetas. Los ZIP quedan en una carpeta local excluida de Git.
Los archivos se leen como datos para el análisis estático.

| Fuente | Casos de origen | Referencia de etiquetas y licencia |
| --- | ---: | --- |
| [OWASP Benchmark Java 1.2](https://github.com/OWASP-Benchmark/BenchmarkJava) | 2.740 | `expectedresults-1.2.csv` y licencia GPL versión 2 en el ZIP. |
| [OWASP Benchmark Python 0.1](https://github.com/OWASP-Benchmark/BenchmarkPython) | 1.230 | `expectedresults-0.1.csv` y licencia GPL versión 3 en el ZIP. |
| [NIST SARD Juliet Java 1.3](https://samate.nist.gov/SARD/test-suites/111) | 28.881 | `Java/manifest.xml`. NIST indica dominio público y CC0 1.0 para los derechos que pudiera reclamar fuera de EE. UU. |

Estos conteos corresponden a las colecciones originales. El muestreo para el
dataset final partirá de los índices oficiales. En los benchmarks, la etiqueta
negativa se refiere al CWE evaluado. En Juliet, un archivo puede contener
métodos de ambas clases. Cada unidad etiquetada debe conservar su ruta, líneas,
ID de origen, CWE y familia para evitar que variantes relacionadas aparezcan en
particiones distintas. Antes de publicar fragmentos, revisa las condiciones de
redistribución de su fuente.
