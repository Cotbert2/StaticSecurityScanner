# Diccionario de datos

Cada fila de `pilot.csv` representa un fragmento de código o configuración con una etiqueta revisada. La procedencia del piloto se documenta en [pilot_sources.md](pilot_sources.md).

| Campo | Descripción |
| --- | --- |
| `id` | Identificador único del registro. |
| `source_project` | Proyecto de origen. Permite agrupar registros al dividir el dataset. |
| `source_ref` | URL y revisión o versión de origen. |
| `source_path` | Ruta del archivo y, cuando se conoce, rango de líneas. |
| `language` | Lenguaje del código o formato de la configuración. |
| `artifact_type` | Tipo de fragmento, como `source`, `api` o `config`. |
| `content` | Contenido del fragmento. |
| `is_vulnerable` | `1` para un caso vulnerable y `0` para un caso sin la debilidad evaluada. |
| `cwe_ids` | Identificadores CWE aplicables. |
| `owasp_web_ids` | Identificadores de OWASP Top 10:2025 aplicables. |
| `owasp_api_ids` | Identificadores de OWASP API Security Top 10:2023 aplicables. |

Los campos de identificadores admiten varios valores separados por `|`. Un campo vacío indica que no se asignó ninguna etiqueta de ese catálogo. El CSV de correspondencias registra una relación por fila, con su fuente y las condiciones de aplicación.

## Particiones

`pilot_split.json` identifica los proyectos del piloto reservados para
entrenamiento, validación y prueba. El dataset final tendrá su propio
manifiesto por proyecto y su documentación de procedencia.

## Dataset del laboratorio

`dataset.csv` mantiene las columnas del piloto y añade los siguientes campos.
Su construcción se documenta en [dataset_sources.md](dataset_sources.md).

| Campo | Descripción |
| --- | --- |
| `family` | Grupo de casos relacionados que debe permanecer en una sola partición. |
| `justification` | Justificación basada en la etiqueta oficial o en el control de seguridad revisado. |
| `split` | Partición fija del registro: `train`, `validation` o `test`. |

El contenido original se conserva para poder auditar el muestreo. El pipeline
elimina marcas de etiquetado al calcular las características. Los proyectos
externos de Assess se registran aparte y no se incorporan al CSV.
