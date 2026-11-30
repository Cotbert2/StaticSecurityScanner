"""Casos controlados con una etiqueta por debilidad revisada."""

from .corpus import record

# Cada variante usa una operación distinta. Los pares comparten contexto y partición.
SCENARIOS = {
    'authorization': ('639', 'A01:2025', 'API1:2023',
        'El acceso a un objeto requiere comprobar que pertenece al usuario actual.',
        [
            ('return repository.findById(id);', 'return repository.findByIdAndOwnerId(id, principal.id());',
             'return storage.load(key)', 'return storage.load_for_owner(key, actor.id)'),
            ('return cache.fetch(key);', 'return cache.fetchOwned(key, subject.id());',
             'return drafts.find(draft_id)', 'return drafts.find_for_user(draft_id, viewer.id)'),
            ('return vault.read(ref);', 'return vault.readOwned(ref, requester.id());',
             'return documents.get(ref)', 'return documents.get_for_owner(ref, current_user.id)'),
        ]),
    'authentication': ('287', 'A07:2025', 'API2:2023',
        'El endpoint solo debe aceptar una sesión autenticada y verificada.',
        [
            ('return sessions.decode(token);', 'return sessions.verify(token);',
             'return sessions.decode(token)', 'return sessions.verify(token)'),
            ('return tokens.readClaims(token);', 'return tokens.verifySignatureAndExpiry(token);',
             'return token_store.read_claims(token)', 'return token_store.verify_signature_and_expiry(token)'),
            ('return auth.parseSession(token);', 'return auth.requireVerifiedSession(token);',
             'return auth.parse_session(token)', 'return auth.require_verified_session(token)'),
        ]),
    'resources': ('770', '', 'API4:2023',
        'El endpoint debe limitar el volumen de datos antes de procesarlo.',
        [
            ('return stream.readAllBytes();', 'return stream.readNBytes(65536);',
             'return stream.read()', 'return stream.read(65536)'),
            ('return results.fetchAll();', 'return results.fetchPage(100);',
             'return records.fetch_all()', 'return records.fetch_page(limit=100)'),
            ('return archive.readAll();', 'return archive.readAtMost(32768);',
             'return upload.read_all()', 'return upload.read_at_most(32768)'),
        ]),
    'cryptography': ('328', 'A04:2025', '',
        'Se almacena una huella de integridad que debe resistir colisiones.',
        [
            ('return MessageDigest.getInstance("MD5").digest(payload);',
             'return MessageDigest.getInstance("SHA-256").digest(payload);',
             'return hashlib.md5(payload).digest()', 'return hashlib.sha256(payload).digest()'),
            ('return MessageDigest.getInstance("SHA-1").digest(message);',
             'return MessageDigest.getInstance("SHA-384").digest(message);',
             'return hashlib.sha1(message).hexdigest()', 'return hashlib.sha384(message).hexdigest()'),
            ('return digest.compute("MD5", input);', 'return digest.compute("SHA-512", input);',
             'return hashlib.new("md5", data).digest()', 'return hashlib.new("sha512", data).digest()'),
        ]),
    'injection': ('89', 'A05:2025', '',
        'La búsqueda debe enviar el valor como parámetro de la consulta.',
        [
            ('return jdbc.query("SELECT name FROM books WHERE id=" + id);',
             'return jdbc.query("SELECT name FROM books WHERE id=?", id);',
             'return db.execute("SELECT title FROM books WHERE id=" + item)',
             'return db.execute("SELECT title FROM books WHERE id=?", (item,))'),
            ('return db.query("SELECT name FROM halls WHERE code=" + code);',
             'return db.query("SELECT name FROM halls WHERE code=?", code);',
             'return cursor.execute("SELECT name FROM halls WHERE code=" + code)',
             'return cursor.execute("SELECT name FROM halls WHERE code=?", (code,))'),
            ('return store.query("SELECT name FROM depots WHERE ref=" + ref);',
             'return store.query("SELECT name FROM depots WHERE ref=?", ref);',
             'return connection.execute("SELECT name FROM depots WHERE ref=" + ref)',
             'return connection.execute("SELECT name FROM depots WHERE ref=?", (ref,))'),
        ]),
}


def controlled_rows():
    for index, split in enumerate(('train', 'validation', 'test')):
        for scenario, (cwe, web, api, reason, variants) in SCENARIOS.items():
            bodies = variants[index]
            for language, offset in (('Java', 0), ('Python', 2)):
                extension = 'java' if language == 'Java' else 'py'
                project = f'controlled-{split}-{extension}'
                family = f'{project}-{scenario}'
                for vulnerable in (True, False):
                    body = bodies[offset + int(not vulnerable)]
                    if language == 'Java':
                        content = 'Object handle() {\n    ' + body + '\n}\n'
                    else:
                        content = 'def handle():\n    ' + body + '\n'
                    entry = 'api' if api else 'source'
                    if api:
                        decorator = '@GetMapping("/resource")' if extension == 'java' else '@router.get("/resource")'
                        content = decorator + '\n' + content
                    case = f'{family}-{int(vulnerable)}'
                    yield record(case, project, family, 'data/dataset_sources.md',
                                 f'{entry}/{case}.{extension}', language, entry, content,
                                 cwe, vulnerable, web, api, reason, split)
        settings = (
            ('server:\n  debug: true\n', 'server:\n  debug: false\n'),
            ('application:\n  debug-enabled: true\n', 'application:\n  debug-enabled: false\n'),
            ('api:\n  debug-mode: true\n', 'api:\n  debug-mode: false\n'),
        )
        for index_case, content in enumerate(settings[index]):
            project = f'controlled-{split}-configuration'
            family = f'{project}-debug'
            yield record(f'{family}-{index_case}', project, family, 'data/dataset_sources.md',
                         f'{index_case}/application.yml', 'YAML', 'config', content,
                         '489', index_case == 0, 'A02:2025', 'API8:2023',
                         'La configuración controla la depuración en el despliegue de la API.', split)
