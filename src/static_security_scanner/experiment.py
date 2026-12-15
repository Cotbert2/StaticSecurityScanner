"""Experimento supervisado y evaluación multietiqueta del laboratorio."""

from pathlib import Path

import joblib
import numpy as np
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, multilabel_confusion_matrix
from sklearn.preprocessing import MultiLabelBinarizer

from .corpus import check_dataset, read_dataset
from .features import scanner_features

VERSION = 1
MIN_SCORE = 0.5
LABEL_FIELDS = ('cwe_ids', 'owasp_web_ids', 'owasp_api_ids')


def partition(path):
    rows = read_dataset(path)
    check_dataset(rows)
    return {split: [row for row in rows if row['split'] == split]
            for split in ('train', 'validation', 'test')}


def labels(row):
    values = [value for field in LABEL_FIELDS for value in row[field].split('|') if value]
    return values + (['vulnerable'] if str(row['is_vulnerable']) == '1' else [])


def fit_candidates(train, validation):
    encoder = MultiLabelBinarizer()
    encoded = encoder.fit_transform([labels(row) for row in train])
    candidates = {
        'logistic_regression': LogisticRegression(max_iter=1500, random_state=42),
        'random_forest': RandomForestClassifier(n_estimators=120, min_samples_leaf=2,
                                               random_state=42, n_jobs=-1),
    }
    features = scanner_features()
    fitted_features = features.fit_transform([row['content'] for row in train])
    # Equilibra cada decisión y da peso comparable a los casos de contexto de API.
    weights = np.array([8 if row['source_project'].startswith('controlled-') else 1 for row in train])
    artifacts = {}
    metrics = {}
    for name, classifier in candidates.items():
        models = {}
        for column, label in enumerate(encoder.classes_):
            outcomes = encoded[:, column]
            counts = np.bincount(outcomes, weights=weights, minlength=2)
            sample_weights = weights * counts.sum() / (2 * counts[outcomes])
            models[str(label)] = clone(classifier).fit(fitted_features, outcomes,
                                                       sample_weight=sample_weights)
        artifact = {
            'version': VERSION, 'name': name, 'features': features, 'models': models,
            'threshold': MIN_SCORE,
        }
        metrics[name] = evaluate(artifact, validation)
        artifacts[name] = artifact
    best = max(metrics, key=lambda name: metrics[name]['owasp_macro_f1'])
    return best, artifacts, metrics


def scores(artifact, texts):
    if not texts:
        return []
    matrix = artifact['features'].transform(texts)
    names = list(artifact['models'])
    columns = np.column_stack([
        artifact['models'][label].predict_proba(matrix)[:, 1] for label in names
    ])
    return [dict(zip(names, map(float, values))) for values in columns]


def predict_labels(artifact, values):
    return {label for label, value in values.items() if value >= artifact['threshold']}


def evaluate(artifact, rows):
    expected = [labels(row) for row in rows]
    predicted = [
        predict_labels(artifact, values) for values in scores(artifact, [row['content'] for row in rows])
    ]
    names = sorted(set(artifact['models']).union(*(set(item) for item in expected)))
    encoder = MultiLabelBinarizer(classes=names)
    real = encoder.fit_transform(expected)
    pred = encoder.transform(predicted)
    report = classification_report(real, pred, target_names=names, output_dict=True, zero_division=0)
    owasp = [name for name in names if ':202' in name and report[name]['support']]
    return {
        'count': len(rows),
        'owasp_macro_f1': float(np.mean([report[name]['f1-score'] for name in owasp])) if owasp else 0.0,
        'report': report,
        'confusion': dict(zip(names, multilabel_confusion_matrix(real, pred).tolist())),
        'errors': [
            {'id': row['id'], 'expected': sorted(truth), 'predicted': sorted(guess),
             'false_positives': sorted(guess.difference(truth)),
             'false_negatives': sorted(set(truth).difference(guess))}
            for row, truth, guess in zip(rows, expected, predicted) if set(truth) != guess
        ],
    }


def train(dataset, model_path):
    splits = partition(dataset)
    best, candidates, metrics = fit_candidates(splits['train'], splits['validation'])
    model_path.parent.mkdir(parents=True, exist_ok=True)
    selected = candidates[best]
    joblib.dump(selected, model_path)
    joblib.dump(candidates, model_path.with_name('candidates.joblib'))
    return selected, metrics


def load_model(path: Path):
    artifact = joblib.load(path)
    if artifact.get('version') != VERSION:
        raise ValueError('La versión del modelo serializado no es compatible.')
    return artifact
