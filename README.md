# StaticSecurityScanner

Proyecto de Desarrollo de Software Seguro para analizar código y configuraciones de microservicios y clasificar posibles hallazgos según OWASP Top 10:2025 y OWASP API Security Top 10:2023. El alcance inicial contempla Java y Python.

## Instalación

Se requiere Python 3.10 o posterior.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[semma]'
static-security-scanner --help
jupyter lab
```

## Demostración del piloto

Desde la raíz del repositorio, con el entorno activado:

```bash
static-security-scanner demo
```

El comando valida los 24 ejemplos controlados de Java y Python, guarda tres
gráficos en `reports/pilot/` y muestra una vista previa de TF-IDF. La vista
previa reserva proyectos completos y ajusta el vectorizador con el resto.
En JupyterLab puedes abrir los PNG desde el panel de archivos.

Las etapas también se pueden ejecutar por separado:

```bash
python scripts/validate_pilot.py
python scripts/explore_pilot.py
python scripts/preview_features.py
```

El diccionario y la procedencia del piloto están en `data/`. Los notebooks
del laboratorio usan el dataset ampliado descrito a continuación.

## Laboratorio SEMMA

Desde la raíz del repositorio, con la instalación del extra `semma`:

```bash
python3 scripts/fetch_public_datasets.py
python3 scripts/build_dataset.py
python3 scripts/fetch_assessment_projects.py
jupyter lab
```

Ejecuta los notebooks de `01_sample.ipynb` a `05_assess.ipynb` en ese orden.
Sample materializa el CSV de trabajo. Model guarda el clasificador seleccionado
y su preprocesamiento en `models/scanner.joblib`. Assess compara ambos candidatos
en la prueba y guarda los resultados del escáner en proyectos reservados. El
[dataset](data/dataset_sources.md) se reconstruye a partir de sus fuentes fijadas.

## Escaneo estático

Con la CLI instalada y el modelo entrenado, ejecuta desde la raíz del proyecto
que quieras analizar:

```bash
static-security-scanner scan . --standards owasp2025,api2023 --format json,html --output reportes
```

Con una instalación editable se usa `models/scanner.joblib` de este repositorio.
Para otra instalación o artefacto, indica `--model /ruta/scanner.joblib` o configura
`SSC_MODEL`. Usa modelos serializados de procedencia conocida. El extra `scan`
instala las dependencias de inferencia.

La herramienta analiza Java, Python, definiciones OpenAPI/Swagger y
configuraciones reconocidas. Extrae ventanas de hasta 120 líneas y conserva su
ubicación. Los reportes incluyen los dos catálogos y marcan los hallazgos
como pendientes de verificación. El modelo aprende patrones de texto y señales
sintácticas. La evaluación en ejemplos controlados y el escaneo de repositorios
externos se interpretan por separado.

## Inventario preliminar de un proyecto

```bash
static-security-scanner discover .
```

El comando imprime un inventario JSON de directorios candidatos según sus
manifiestos y de archivos fuente Java, Python, JavaScript y TypeScript. Un
`pom.xml` identifica un directorio candidato. El comando solo examina rutas.

## Organización

- `data/` contiene el dataset piloto, su procedencia, las particiones por
  proyecto y el mapeo CWE–OWASP.
- `notebooks/` contiene los cinco notebooks SEMMA.
- `src/static_security_scanner/` contiene la CLI, el inventario, el contrato
  de unidades de análisis y los módulos de características, modelado y reportes.
- `models/` documenta dónde se generan los pipelines serializados.
- `docs/` se reserva para el informe técnico y los reportes versionados.

El extra `semma` incluye las herramientas de notebooks. El extra `scan`
agrupa las dependencias de inferencia, sin JupyterLab.

## Fuentes públicas

Descarga o verifica OWASP Benchmark Java, OWASP Benchmark Python y NIST
SARD Juliet Java con `python3 scripts/fetch_public_datasets.py`. Las
revisiones y etiquetas de origen están documentadas en
[`data/public_sources.md`](data/public_sources.md).
