# Documentación de entrega

El [informe técnico en PDF](informe/informe.pdf) usa el formato IEEE de
conferencia. Su fuente es [informe.tex](informe/informe.tex) y las tres
figuras vectoriales se incluyen en el directorio `informe/figuras/`, junto
con sus fuentes PlantUML.

Para compilar el documento con una instalación de LaTeX que incluya
IEEEtran, ejecuta desde la raíz del repositorio:

```bash
cd docs/informe
latexmk -pdf informe.tex
```

Las figuras PDF ya están listas para compilar. Si se modifica un diagrama,
se puede exportar de nuevo a SVG con PlantUML y convertir a PDF vectorial
con rsvg-convert.

Los reportes de evaluación y escaneo generados localmente se guardan en
`reports/`. El README del repositorio indica cómo reproducirlos.
