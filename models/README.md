# Modelos

`04_model.ipynb` guarda el pipeline seleccionado en `scanner.joblib` y los
candidatos en `candidates.joblib`. El comando `scan` consume el primero;
`05_assess.ipynb` usa ambos para documentar la evaluación. Los artefactos se
generan con el dataset fijado y se excluyen de Git. Carga archivos
serializados únicamente de procedencia conocida.

## Modelo para integración continua

`ci-scanner.joblib` conserva las características y clasificadores del
experimento SEMMA ajustado con ejemplos adicionales de TypeScript/NestJS.
Se genera con `python scripts/train_ci_model.py` después de construir el
dataset. `ci-typescript-assessment.json` contiene la evaluación controlada
y la versión de scikit-learn que usa el workflow. La prueba de cuatro
fragmentos muestra cobertura inicial de autorización y autenticación.
No estima el rendimiento sobre todos los controladores de NestJS.
