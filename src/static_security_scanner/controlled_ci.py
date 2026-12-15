"""Casos controlados de integración continua para TypeScript/NestJS y configuración.

Cada escenario contiene cuatro pares vulnerables/seguros con operaciones distintas.
El entrenamiento usa los dos primeros pares; validación y prueba usan los dos
restantes. Las etiquetas OWASP/CWE se asignan solo a los casos vulnerables.
"""

from .corpus import record

# Metadatos por escenario: CWE, OWASP web/API, tipo de artefacto y justificación.
SCENARIOS = [
    {
        'key': 'authorization',
        'cwe': '639', 'web': 'A01:2025', 'api': 'API1:2023', 'kind': 'api',
        'reason': 'El acceso a un objeto requiere comprobar que pertenece al usuario actual.',
        'source': 'https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/',
        'pairs': [
            ('return this.store.find(id);',
             'return this.store.findForOwner(id, actor.id);'),
            ('return this.vault.read(key);',
             'return this.vault.readOwned(key, principal.id);'),
            ('return this.catalog.get(code);',
             'return this.catalog.getForOwner(code, viewer.id);'),
            ('return this.drafts.load(ref);',
             'return this.drafts.loadForOwner(ref, session.userId);'),
        ],
    },
    {
        'key': 'authentication',
        'cwe': '287', 'web': 'A07:2025', 'api': 'API2:2023', 'kind': 'api',
        'reason': 'El endpoint solo debe aceptar una sesión autenticada y verificada.',
        'source': 'https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/',
        'pairs': [
            ('return this.sessions.decode(token);',
             'return this.sessions.verify(token);'),
            ('return this.provider.readClaims(token);',
             'return this.provider.verifySignatureAndExpiry(token);'),
            ('return this.tokens.parseSession(token);',
             'return this.tokens.requireVerifiedSession(token);'),
            ('return this.auth.decode(token);',
             'return this.auth.verify(token);'),
        ],
    },
    {
        'key': 'resources',
        'cwe': '770', 'web': '', 'api': 'API4:2023', 'kind': 'api',
        'reason': 'El endpoint debe limitar el volumen de datos antes de procesarlo.',
        'source': 'https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/',
        'pairs': [
            ('return this.stream.readAllBytes();',
             'return this.stream.readNBytes(65536);'),
            ('return this.results.fetchAll();',
             'return this.results.fetchPage(100);'),
            ('return this.archive.readAll();',
             'return this.archive.readAtMost(32768);'),
            ('return this.upload.read_all();',
             'return this.upload.read_at_most(32768);'),
        ],
    },
    {
        'key': 'misconfig_debug',
        'cwe': '489', 'web': 'A02:2025', 'api': 'API8:2023', 'kind': 'config',
        'language': 'YAML', 'extension': 'yml',
        'reason': 'La configuración controla la exposición de depuración en el despliegue de la API.',
        'source': 'https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/',
        'pairs': [
            ('server:\n  debug: true\n', 'server:\n  debug: false\n'),
            ('application:\n  debug-enabled: true\n', 'application:\n  debug-enabled: false\n'),
            ('api:\n  debug-mode: true\n', 'api:\n  debug-mode: false\n'),
            ('service:\n  debug-trace: true\n', 'service:\n  debug-trace: false\n'),
        ],
    },
    {
        'key': 'misconfig_cookie',
        'cwe': '614', 'web': 'A02:2025', 'api': 'API8:2023', 'kind': 'config',
        'language': 'YAML', 'extension': 'yml',
        'reason': 'La cookie de sesión debe incluir el atributo Secure en despliegues con TLS.',
        'source': 'https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/',
        'pairs': [
            ('session:\n  cookie:\n    secure: false\n',
             'session:\n  cookie:\n    secure: true\n'),
            ('server:\n  session:\n    cookie-secure: false\n',
             'server:\n  session:\n    cookie-secure: true\n'),
            ('auth:\n  cookie:\n    secure-flag: false\n',
             'auth:\n  cookie:\n    secure-flag: true\n'),
            ('http:\n  session:\n    secure-cookie: false\n',
             'http:\n  session:\n    secure-cookie: true\n'),
        ],
    },
    {
        'key': 'crypto_hash',
        'cwe': '328', 'web': 'A04:2025', 'api': '', 'kind': 'source',
        'reason': 'Se almacena una huella de integridad que debe resistir colisiones.',
        'source': 'https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/',
        'pairs': [
            ("return crypto.createHash('md5').update(data).digest('hex');",
             "return crypto.createHash('sha256').update(data).digest('hex');"),
            ("return crypto.createHash('sha1').update(message).digest('hex');",
             "return crypto.createHash('sha384').update(message).digest('hex');"),
            ("return digest.compute('MD5', payload);",
             "return digest.compute('SHA-512', payload);"),
            ("return legacyHash('md5', value);",
             "return crypto.createHash('sha256').update(value).digest('hex');"),
        ],
    },
    {
        'key': 'crypto_random',
        'cwe': '330', 'web': 'A04:2025', 'api': '', 'kind': 'source',
        'reason': 'Los tokens de seguridad requieren una fuente aleatoria criptográfica.',
        'source': 'https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/',
        'pairs': [
            ('return Math.random().toString(36).slice(2);',
             "return crypto.randomBytes(32).toString('hex');"),
            ('const token = Date.now().toString(); return token;',
             "return crypto.randomUUID();"),
            ('return Math.floor(Math.random() * 1000000).toString();',
             "return crypto.randomBytes(16).toString('hex');"),
            ('return String(performance.now());',
             "return crypto.randomBytes(32).toString('base64url');"),
        ],
    },
    {
        'key': 'injection_sql',
        'cwe': '89', 'web': 'A05:2025', 'api': '', 'kind': 'source',
        'reason': 'La consulta debe enviar los valores como parámetros enlazados.',
        'source': 'https://owasp.org/Top10/2025/A05_2025-Injection/',
        'pairs': [
            ('return db.query("SELECT name FROM books WHERE id=" + id);',
             'return db.query("SELECT name FROM books WHERE id=?", id);'),
            ('return connection.execute("SELECT name FROM halls WHERE code=" + code);',
             'return connection.execute("SELECT name FROM halls WHERE code=$1", [code]);'),
            ('return knex.raw("SELECT title FROM items WHERE ref=" + ref);',
             "return knex('items').where({ ref }).first();"),
            ('return cursor.execute("UPDATE accounts SET balance=" + amount + " WHERE id=" + id);',
             'return cursor.execute("UPDATE accounts SET balance=? WHERE id=?", [amount, id]);'),
        ],
    },
    {
        'key': 'injection_html',
        'cwe': '79', 'web': 'A05:2025', 'api': '', 'kind': 'source',
        'reason': 'Los datos del usuario deben codificarse antes de insertarse en HTML.',
        'source': 'https://owasp.org/Top10/2025/A05_2025-Injection/',
        'pairs': [
            ('return res.send("<h1>" + req.query.q + "</h1>");',
             'return res.send(escapeHtml("<h1>" + req.query.q + "</h1>"));'),
            ('element.innerHTML = userInput; return element;',
             'element.textContent = userInput; return element;'),
            ('return template.render("<div>" + name + "</div>");',
             'return template.render("<div>{{ name }}</div>", { name });'),
            ('return document.write(location.hash);',
             'return element.append(document.createTextNode(location.hash));'),
        ],
    },
    {
        'key': 'insecure_design',
        'cwe': '602', 'web': 'A06:2025', 'api': '', 'kind': 'api',
        'reason': 'La lógica de negocio y los controles de seguridad deben aplicarse en el servidor.',
        'source': 'https://owasp.org/Top10/2025/A06_2025-Insecure_Design/',
        'pairs': [
            ("if (req.body.isAdmin) return this.admin.panel(); return this.public.panel();",
             "if (req.user.role === 'ADMIN') return this.admin.panel(); return this.public.panel();"),
            ('const total = req.body.price * req.body.quantity; return this.orders.create(total);',
             'const total = this.catalog.priceOf(req.body.productId) * req.body.quantity; return this.orders.create(total);'),
            ('if (req.body.discountApproved) return this.refunds.approve(id);',
             'return this.refunds.approveIfEligible(id, req.user.id);'),
            ("const user = { id: req.body.id, role: req.body.role }; return this.users.create(user);",
             "const user = { id: req.user.id, role: 'USER' }; return this.users.create(user);"),
        ],
    },
    {
        'key': 'data_integrity',
        'cwe': '502', 'web': 'A08:2025', 'api': '', 'kind': 'source',
        'reason': 'Los datos no confiables no deben deserializarse sin validación segura.',
        'source': 'https://owasp.org/Top10/2025/A08_2025-Software_or_Data_Integrity_Failures/',
        'pairs': [
            ('return serialize.unserialize(req.body.payload);',
             'return schema.parse(JSON.parse(req.body.payload));'),
            ('return nodeSerialize.unserialize(req.body.data);',
             'return this.codec.decode(req.body.data, schema);'),
            ('return yaml.load(req.body.text);',
             'return yaml.safeLoad(req.body.text);'),
            ('return deserializeObject(req.body.state);',
             'return schema.parse(JSON.parse(req.body.state));'),
        ],
    },
    {
        'key': 'logging_sensitive',
        'cwe': '532', 'web': 'A09:2025', 'api': '', 'kind': 'source',
        'reason': 'Los registros de seguridad no deben contener credenciales ni tokens.',
        'source': 'https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/',
        'pairs': [
            ("logger.info('login', { email: req.body.email, password: req.body.password }); return true;",
             "logger.info('login', { email: req.body.email, outcome: 'ok' }); return true;"),
            ("logger.debug('token=' + req.headers.authorization); return user;",
             "logger.debug('authenticated', { userId: user.id }); return user;"),
            ('console.log(req.body); return res.sendStatus(200);',
             'console.log({ route: req.path, status: 200 }); return res.sendStatus(200);'),
            ("audit.log('session ' + token); return true;",
             "audit.log({ event: 'session', userId: user.id }); return true;"),
        ],
    },
    {
        'key': 'logging_injection',
        'cwe': '117', 'web': 'A09:2025', 'api': '', 'kind': 'source',
        'reason': 'La entrada del usuario debe neutralizarse antes de escribirla en registros.',
        'source': 'https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/',
        'pairs': [
            ("logger.info('user=' + req.query.name); return true;",
             "logger.info('user=%s', sanitize(req.query.name)); return true;"),
            ("console.log(req.headers['user-agent']); return ok;",
             "console.log(sanitize(req.headers['user-agent'])); return ok;"),
            ("audit.write('action: ' + req.body.action);",
             "audit.write('action=%s', sanitize(req.body.action));"),
            ("logger.warn('search ' + query);",
             'logger.warn({ query: sanitize(query) });'),
        ],
    },
    {
        'key': 'api3_mass_assignment',
        'cwe': '915', 'web': '', 'api': 'API3:2023', 'kind': 'api',
        'reason': 'La API debe limitar los propiedades del objeto que el cliente puede leer o modificar.',
        'source': 'https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/',
        'pairs': [
            ('Object.assign(user, req.body); return this.users.save(user);',
             "return this.users.update(id, pick(req.body, ['name', 'email']));"),
            ('return this.users.update(id, body);',
             'return this.users.update(id, toUserDto(body));'),
            ('return this.profile.patch({ ...current, ...req.body });',
             "return this.profile.patch(id, pick(req.body, ['displayName', 'phone']));"),
            ('user.permissions = req.body.permissions; return this.users.save(user);',
             "user.displayName = pick(req.body, ['displayName']).displayName; return this.users.save(user);"),
        ],
    },
    {
        'key': 'api5_function_auth',
        'cwe': '285', 'web': 'A01:2025', 'api': 'API5:2023', 'kind': 'api',
        'reason': 'Cada función o endpoint privilegiado debe verificar el rol autorizado.',
        'source': 'https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/',
        'pairs': [
            ('return this.admin.listUsers();',
             "this.roles.assert(req.user, 'ADMIN'); return this.admin.listUsers();"),
            ('return this.reports.exportAll();',
             'if (!req.user.isAdmin) throw new ForbiddenException(); return this.reports.exportAll();'),
            ('return this.users.remove(id);',
             "this.roles.require(req.user, 'ADMIN'); return this.users.remove(id);"),
            ('return this.audit.listAllEvents();',
             "this.roles.check(req.user, ['ADMIN']); return this.audit.listAllEvents();"),
        ],
    },
    {
        'key': 'api6_business_flow',
        'cwe': '799', 'web': '', 'api': 'API6:2023', 'kind': 'api',
        'reason': 'Los flujos sensibles deben limitar la frecuencia, automatización y abuso.',
        'source': 'https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/',
        'pairs': [
            ('return this.orders.checkout(req.body);',
             'if (!this.throttler.allow(req.user.id, 5)) throw new TooManyRequestsException(); return this.orders.checkout(req.user.id, req.body);'),
            ('return this.passwords.sendReset(req.body.email);',
             'if (!this.throttler.allow(req.ip, 3)) throw new TooManyRequestsException(); return this.passwords.sendReset(req.body.email);'),
            ('return this.coupons.redeem(req.body.code, req.user.id);',
             'return this.coupons.redeemOnce(req.body.code, req.user.id);'),
            ('return this.otp.checkCode(req.body.code);',
             'if (!this.otp.canAttempt(req.user.id)) throw new TooManyRequestsException(); return this.otp.checkCode(req.user.id, req.body.code);'),
        ],
    },
    {
        'key': 'api7_ssrf',
        'cwe': '918', 'web': '', 'api': 'API7:2023', 'kind': 'api',
        'reason': 'Las peticiones salientes deben restringirse a destinos permitidos y validados.',
        'source': 'https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/',
        'pairs': [
            ('return http.get(req.query.url);',
             'const target = validateAllowedUrl(req.query.url); return http.get(target);'),
            ('return fetch(req.body.webhookUrl);',
             'const target = new URL(req.body.webhookUrl); if (!isAllowedHost(target.hostname)) throw new BadRequestException(); return fetch(target);'),
            ('return axios.get(req.query.target);',
             'return axios.get(requireHttpsAllowlisted(req.query.target));'),
            ('return this.proxy.fetch(req.body.endpoint);',
             'return this.proxy.fetch(validatePublicUrl(req.body.endpoint));'),
        ],
    },
    {
        'key': 'api9_inventory',
        'cwe': '1059', 'web': '', 'api': 'API9:2023', 'kind': 'api',
        'reason': 'Los endpoints deben estar inventariados, versionados y sin rutas internas expuestas.',
        'source': 'https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/',
        'pairs': [
            ("return { endpoint: '/api/v1/internal/debug', env: process.env };",
             "return { endpoint: '/api/v2/health', status: 'ok' };"),
            ('const legacy = this.config.getLegacyShadowRoutes(); return legacy;',
             'const documented = this.routes.listPublished(); return documented;'),
            ('return this.debug.exportEnvironment();',
             'return this.health.publicStatus();'),
            ('return this.oldApi.listDeprecatedRoutes();',
             'return this.apiCatalog.listDocumentedRoutes();'),
        ],
    },
    {
        'key': 'api10_unsafe_consumption',
        'cwe': '20', 'web': '', 'api': 'API10:2023', 'kind': 'api',
        'reason': 'Las respuestas de servicios de terceros deben validarse y limitarse antes de usarse.',
        'source': 'https://owasp.org/API-Security/editions/2023/en/0xa10-unsafe-consumption-of-apis/',
        'pairs': [
            ('const response = await fetch(req.body.url); return response.json();',
             'const response = await fetch(req.body.url, { signal: AbortSignal.timeout(3000) }); const data = await response.json(); return partnerSchema.parse(data);'),
            ('return axios.get(req.query.endpoint).then(r => r.data);',
             'const data = await axios.get(allowlisted(req.query.endpoint), { timeout: 3000 }); return partnerSchema.parse(data.data);'),
            ('const profile = await this.partner.getUser(id); return profile;',
             'const profile = await this.partner.getUser(id); return partnerUserSchema.parse(profile);'),
            ('return this.client.request(req.body.payload);',
             'return this.client.request(validatePartnerPayload(req.body.payload));'),
        ],
    },
    {
        'key': 'supply_chain_npm',
        'cwe': '1104', 'web': 'A03:2025', 'api': '', 'kind': 'config',
        'language': 'JSON', 'extension': 'json',
        'reason': 'El manifiesto usa dependencias obsoletas o no mantenidas sin actualizar.',
        'source': 'https://owasp.org/Top10/2025/A03_2025-Software_Supply_Chain_Failures/',
        'pairs': [
            ('{\n  "dependencies": {\n    "request": "2.88.2"\n  }\n}\n',
             '{\n  "dependencies": {\n    "undici": "7.2.0"\n  }\n}\n'),
            ('{\n  "dependencies": {\n    "lodash": "4.17.15"\n  }\n}\n',
             '{\n  "dependencies": {\n    "lodash": "4.17.21"\n  }\n}\n'),
            ('{\n  "dependencies": {\n    "axios": "0.21.1"\n  }\n}\n',
             '{\n  "dependencies": {\n    "axios": "1.7.9"\n  }\n}\n'),
            ('{\n  "dependencies": {\n    "node-fetch": "2.6.0"\n  }\n}\n',
             '{\n  "dependencies": {\n    "node-fetch": "3.3.2"\n  }\n}\n'),
        ],
    },
    {
        'key': 'supply_chain_python',
        'cwe': '1104', 'web': 'A03:2025', 'api': '', 'kind': 'config',
        'language': 'Text', 'extension': 'txt',
        'reason': 'El archivo de requisitos fija versiones antiguas de dependencias.',
        'source': 'https://owasp.org/Top10/2025/A03_2025-Software_Supply_Chain_Failures/',
        'pairs': [
            ('django==2.2.0\n', 'Django==5.1.5\n'),
            ('requests==2.20.0\n', 'requests==2.32.3\n'),
            ('flask==1.0.2\n', 'Flask==3.1.0\n'),
            ('pyyaml==5.1\n', 'PyYAML==6.0.2\n'),
        ],
    },
]


def _wrap(kind, code):
    if kind == 'config':
        return code
    if kind == 'api':
        return '@Get("resource")\nhandle() {\n  ' + code.replace('\n', '\n  ') + '\n}'
    return 'function handle(req, res) {\n  ' + code.replace('\n', '\n  ') + '\n}'


def ci_controlled_rows():
    for split in ('train', 'validation', 'test'):
        for scenario in SCENARIOS:
            pairs = scenario['pairs']
            if len(pairs) != 4:
                raise ValueError(f'{scenario["key"]} debe tener cuatro pares.')
            indices = (0, 1) if split == 'train' else (2,) if split == 'validation' else (3,)
            for index in indices:
                bad, good = pairs[index]
                extension = scenario.get('extension', 'ts')
                language = scenario.get('language', 'TypeScript')
                artifact_type = scenario['kind']
                for vulnerable, code in ((True, bad), (False, good)):
                    key = scenario['key']
                    yield record(
                        f'controlled-ci-{split}-{key}-{index}-{int(vulnerable)}',
                        f'controlled-ci-{split}',
                        f'controlled-ci-{split}-{key}',
                        scenario['source'],
                        f'ci-controlled/{key}-{index}-{int(vulnerable)}.{extension}',
                        language,
                        artifact_type,
                        _wrap(artifact_type, code),
                        scenario['cwe'] if vulnerable else '',
                        vulnerable,
                        scenario['web'],
                        scenario['api'],
                        scenario['reason'],
                        split,
                    )
