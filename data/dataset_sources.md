# Dataset del laboratorio

Las fuentes públicas se fijan en [public_sources.json](public_sources.json).
El CSV de trabajo se reconstruye localmente a partir de las fuentes originales.

```bash
python3 scripts/fetch_public_datasets.py
python3 scripts/build_dataset.py
```

Se muestrea por CWE y clase en OWASP Benchmark. Juliet aporta pares de métodos
con tratamiento de excepciones. Los casos controlados del paquete se organizan
por proyecto, lenguaje y escenario. Los pares de una familia comparten
partición. Los casos controlados son fragmentos estáticos con contratos
explícitos para los métodos llamados y se usan para estudiar la clasificación.

El CSV incluye origen, familia, etiqueta, justificación y partición. Una
etiqueta negativa se refiere a la debilidad evaluada. Los campos CWE y OWASP
solo se asignan a positivos con respaldo. La prueba de casos controlados se
reporta por separado de cualquier evaluación posterior en aplicaciones reales.

## Casos controlados de integración continua

`src/static_security_scanner/controlled_ci.py` agrega pares vulnerables/seguros
de TypeScript/NestJS y configuración para el modelo de integración continua
(`scripts/train_ci_model.py`). Los fragmentos se basan en las guías oficiales
de OWASP Top 10:2025 y OWASP API Security Top 10:2023 enlazadas en
`data/cwe_owasp.csv`: cubren autorización por objeto, autenticación, recursos,
configuración, criptografía, inyección, diseño inseguro, integridad de datos,
registro y alertas, cadena de suministro, propiedades de objetos, autorización
por función, flujos de negocio sensibles, SSRF, inventario de API y consumo de
API de terceros. Cada escenario mantiene pares separados para entrenamiento,
validación y prueba; son fixtures controlados y no sustituyen la evaluación
en repositorios reales.
