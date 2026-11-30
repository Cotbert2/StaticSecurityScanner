"""Representación de texto compartida por el piloto y el entrenamiento."""

from sklearn.feature_extraction.text import TfidfVectorizer


def make_vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(
        analyzer="char", ngram_range=(3, 5), lowercase=False, max_features=300
    )
