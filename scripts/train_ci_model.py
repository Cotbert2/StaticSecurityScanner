"""Ajusta el modelo SEMMA con casos controlados de TypeScript/NestJS y configuración."""

import json
from pathlib import Path

import joblib
import sklearn

from static_security_scanner.controlled_ci import ci_controlled_rows
from static_security_scanner.experiment import evaluate, fit_candidates, partition

ROOT = Path(__file__).resolve().parents[1]


def main():
    splits = partition(ROOT / 'data' / 'dataset.csv')
    extra = {'train': [], 'validation': [], 'test': []}
    for row in ci_controlled_rows():
        extra[row['split']].append(row)
    winner, candidates, validation = fit_candidates(
        splits['train'] + extra['train'],
        splits['validation'] + extra['validation'],
    )
    artifact = candidates[winner]
    artifact['runtime'] = {'scikit-learn': sklearn.__version__}
    result = evaluate(artifact, extra['test'])
    output = ROOT / 'models'
    joblib.dump(artifact, output / 'ci-scanner.joblib', compress=3)
    evidence = {
        'model': winner,
        'runtime': artifact['runtime'],
        'validation_macro_f1': {name: values['owasp_macro_f1'] for name, values in validation.items()},
        'controlled_cases': {split: len(rows) for split, rows in extra.items()},
        'labels': sorted(artifact['models']),
        'typescript_controlled_test': result,
    }
    (output / 'ci-typescript-assessment.json').write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2) + '\n', encoding='utf-8'
    )
    print(json.dumps({
        'model': winner,
        'train_cases': len(splits['train']) + len(extra['train']),
        'validation_cases': len(splits['validation']) + len(extra['validation']),
        'controlled_test_cases': result['count'],
        'controlled_test_macro_f1': result['owasp_macro_f1'],
        'labels': len(artifact['models']),
        'errors': len(result['errors']),
    }, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
