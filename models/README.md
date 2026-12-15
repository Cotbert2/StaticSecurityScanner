# Modelos

`04_model.ipynb` guarda el pipeline seleccionado en `scanner.joblib` y los
candidatos en `candidates.joblib`. El comando `scan` consume el primero;
`05_assess.ipynb` usa ambos para documentar la evaluación. Los artefactos se
generan con el dataset fijado y se excluyen de Git. Carga archivos
serializados únicamente de procedencia conocida.

## Modelo para integración continua

`ci-scanner.joblib` conserva las características y clasificadores del
experimento SEMMA ajustado con ejemplos controlados de TypeScript/NestJS y
configuración (`src/static_security_scanner/controlled_ci.py`). Se genera con
`python scripts/train_ci_model.py` después de construir el dataset.
`ci-typescript-assessment.json` contiene la evaluación controlada y la versión
de scikit-learn que usa el workflow. Los casos controlados cubren las diez
categorías de OWASP Top 10:2025 y las diez de OWASP API Security Top 10:2023;
la prueba de 42 fragmentos (vulnerables y seguros) muestra la cobertura inicial
de las categorías, pero no estima el rendimiento sobre todos los controladores
reales de NestJS. Las etiquetas de entrenamiento incluyen CWE y OWASP según
`data/cwe_owasp.csv`; las nuevas categorías se reportan como hallazgos y la
política de bloqueo del pipeline se mantiene en `ci.py`.
