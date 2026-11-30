"""Ajusta el modelo SEMMA con casos controlados adicionales de TypeScript."""

import json
from pathlib import Path

import joblib
import sklearn

from static_security_scanner.experiment import evaluate, fit_candidates, partition

ROOT = Path(__file__).resolve().parents[1]

# Los tres grupos usan API y operaciones distintas. Cada par cambia un control.
AUTHORIZATION = [
    [('this.store.find(id)', 'this.store.findForOwner(id, actor.id)'),
     ('this.vault.read(key)', 'this.vault.readOwned(key, principal.id)')],
    [('this.catalog.get(code)', 'this.catalog.getForOwner(code, viewer.id)')],
    [('this.drafts.load(ref)', 'this.drafts.loadForOwner(ref, session.userId)')],
]
AUTHENTICATION = [
    [('this.sessions.decode(token)', 'this.sessions.verify(token)'),
     ('this.provider.readClaims(token)', 'this.provider.verifySignature(token)')],
    [('this.tokens.parseSession(token)', 'this.tokens.requireVerifiedSession(token)')],
    [('this.auth.decode(token)', 'this.auth.verify(token)')],
]


def typescript_cases(index):
    for api, web, cwe, pairs, method in (
        ('API1:2023', 'A01:2025', 'CWE-639', AUTHORIZATION[index], 'Get'),
        ('API2:2023', 'A07:2025', 'CWE-287', AUTHENTICATION[index], 'Post'),
    ):
        for number, pair in enumerate(pairs):
            for offset, operation in enumerate(pair):
                vulnerable = offset == 0
                yield {
                    'id': f'nest-{index}-{method}-{number}-{offset}',
                    'source_project': f'controlled-nest-{index}',
                    'content': f'@{method}("resource")\nhandle() {{\n  return {operation};\n}}',
                    'is_vulnerable': '1' if vulnerable else '0',
                    'cwe_ids': cwe if vulnerable else '',
                    'owasp_web_ids': web if vulnerable else '',
                    'owasp_api_ids': api if vulnerable else '',
                }


def main():
    splits = partition(ROOT / 'data' / 'dataset.csv')
    train_ts, validation_ts, test_ts = [list(typescript_cases(i)) for i in range(3)]
    winner, candidates, validation = fit_candidates(
        splits['train'] + train_ts, splits['validation'] + validation_ts,
    )
    artifact = candidates[winner]
    artifact['runtime'] = {'scikit-learn': sklearn.__version__}
    result = evaluate(artifact, test_ts)
    output = ROOT / 'models'
    joblib.dump(artifact, output / 'ci-scanner.joblib', compress=3)
    evidence = {
        'model': winner, 'runtime': artifact['runtime'],
        'validation_macro_f1': {name: values['owasp_macro_f1'] for name, values in validation.items()},
        'typescript_controlled_test': result,
    }
    (output / 'ci-typescript-assessment.json').write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2) + '\n', encoding='utf-8'
    )
    print(json.dumps({
        'model': winner, 'typescript_cases': result['count'],
        'typescript_macro_f1': result['owasp_macro_f1'], 'errors': result['errors'],
    }, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
