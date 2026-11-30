"""Entrenamiento y selección de clasificadores supervisados."""

import json
from pathlib import Path

from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
from sklearn.pipeline import make_pipeline
from sklearn.svm import LinearSVC

from .features import make_vectorizer


def partition_by_project(rows, manifest: Path):
    projects = json.loads(manifest.read_text(encoding="utf-8"))
    expected = {"train", "validation", "test"}
    if set(projects) != expected or not all(projects.values()):
        raise ValueError("Se requieren particiones de entrenamiento, validación y prueba.")
    memberships = [project for group in projects.values() for project in group]
    if len(memberships) != len(set(memberships)):
        raise ValueError("Cada proyecto debe pertenecer a una sola partición.")
    if set(memberships) != {row["source_project"] for row in rows}:
        raise ValueError("Las particiones deben cubrir todos los proyectos del dataset.")
    return {
        split: [row for row in rows if row["source_project"] in members]
        for split, members in projects.items()
    }


def inputs_and_labels(rows):
    return [row["content"] for row in rows], [int(row["is_vulnerable"]) for row in rows]


def train_candidates(train, validation):
    train_text, train_labels = inputs_and_labels(train)
    validation_text, validation_labels = inputs_and_labels(validation)
    classifiers = {
        "logistic_regression": LogisticRegression(class_weight="balanced", random_state=42),
        "linear_svm": LinearSVC(class_weight="balanced", random_state=42),
    }
    pipelines = {}
    scores = {}
    for name, classifier in classifiers.items():
        pipeline = make_pipeline(make_vectorizer(), classifier)
        pipeline.fit(train_text, train_labels)
        scores[name] = f1_score(
            validation_labels, pipeline.predict(validation_text),
            labels=[0, 1], average="macro", zero_division=0,
        )
        pipelines[name] = pipeline
    selected = max(scores, key=scores.get)
    return selected, pipelines[selected], scores
