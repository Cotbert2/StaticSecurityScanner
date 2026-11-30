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
cubren las cinco fases de SEMMA con el piloto. Ejecuta `04_model.ipynb` para
comparar dos clasificadores y guardar el pipeline binario en `models/pilot.joblib`.
Luego ejecuta `05_assess.ipynb` para evaluar el proyecto reservado y generar
`reports/pilot/assessment.json` y `reports/pilot/assessment.html`. Los resultados
describen el piloto. El dataset final, la clasificación OWASP y el comando
`scan` siguen pendientes.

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
agrupa las dependencias previstas para la inferencia, sin JupyterLab.

## Fuentes públicas

Descarga o verifica OWASP Benchmark Java, OWASP Benchmark Python y NIST
SARD Juliet Java con `python3 scripts/fetch_public_datasets.py`. Las
revisiones y etiquetas de origen están documentadas en
[`data/public_sources.md`](data/public_sources.md).
