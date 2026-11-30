# Modelos

`04_model.ipynb` guarda el pipeline seleccionado en `scanner.joblib` y los
candidatos en `candidates.joblib`. El comando `scan` consume el primero;
`05_assess.ipynb` usa ambos para documentar la evaluación. Los artefactos se
generan con el dataset fijado y se excluyen de Git. Carga archivos
serializados únicamente de procedencia conocida.
