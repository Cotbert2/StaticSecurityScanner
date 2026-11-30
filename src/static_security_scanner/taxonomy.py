"""Catálogos de referencia y recomendaciones por categoría."""

WEB = 'owasp2025'
API = 'api2023'
CATALOGS = {
    WEB: {
        'A01:2025': 'Broken Access Control',
        'A02:2025': 'Security Misconfiguration',
        'A03:2025': 'Software Supply Chain Failures',
        'A04:2025': 'Cryptographic Failures',
        'A05:2025': 'Injection',
        'A06:2025': 'Insecure Design',
        'A07:2025': 'Authentication Failures',
        'A08:2025': 'Software or Data Integrity Failures',
        'A09:2025': 'Security Logging and Alerting Failures',
        'A10:2025': 'Mishandling of Exceptional Conditions',
    },
    API: {
        'API1:2023': 'Broken Object Level Authorization',
        'API2:2023': 'Broken Authentication',
        'API3:2023': 'Broken Object Property Level Authorization',
        'API4:2023': 'Unrestricted Resource Consumption',
        'API5:2023': 'Broken Function Level Authorization',
        'API6:2023': 'Unrestricted Access to Sensitive Business Flows',
        'API7:2023': 'Server Side Request Forgery',
        'API8:2023': 'Security Misconfiguration',
        'API9:2023': 'Improper Inventory Management',
        'API10:2023': 'Unsafe Consumption of APIs',
    },
}
REMEDIATION = {
    'A01:2025': 'Comprueba identidad, permisos y pertenencia antes de acceder al recurso.',
    'A02:2025': 'Restringe los ajustes de depuración, permisos y exposición en producción.',
    'A04:2025': 'Usa primitivas criptográficas apropiadas para la finalidad y revisa su configuración.',
    'A05:2025': 'Separa los datos de las instrucciones mediante parámetros o APIs que apliquen la codificación adecuada.',
    'A07:2025': 'Verifica la credencial o la sesión antes de ejecutar la operación protegida.',
    'A08:2025': 'Verifica la procedencia e integridad de los datos antes de procesarlos.',
    'A10:2025': 'Captura errores específicos y conserva los controles de seguridad al manejar excepciones.',
    'API1:2023': 'Verifica el permiso del usuario sobre cada objeto solicitado.',
    'API2:2023': 'Valida la autenticidad y vigencia de la credencial antes de procesar la solicitud.',
    'API4:2023': 'Aplica límites de tamaño, paginación o cuotas antes de asignar recursos.',
    'API8:2023': 'Restringe la configuración de la API al mínimo necesario para el despliegue.',
}
