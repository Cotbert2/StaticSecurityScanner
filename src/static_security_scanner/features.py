"""Representación de texto compartida por el piloto y el entrenamiento."""

from sklearn.feature_extraction.text import TfidfVectorizer


def make_vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(
        analyzer="char", ngram_range=(3, 5), lowercase=False, max_features=300
    )


def clean_content(content: str) -> str:
    """Oculta identificadores y comentarios usados para etiquetar los benchmarks."""
    import re

    content = re.sub(r'/\*.*?\*/|(?m:^\s*//[^\n]*)', '', content, flags=re.S)
    content = re.sub(r"(?s)\A\s*(?:'''|\x22{3}).*?(?:'''|\x22{3})", '', content)
    content = re.sub(r'(?m)^\s*#.*$', '', content)
    content = re.sub(r'BenchmarkTest\d+', 'Case', content, flags=re.I)
    content = re.sub(r'/benchmark/[\w-]+/Case', '/route/case', content, flags=re.I)
    content = re.sub(r'\bCWE\d+_\w+\b', 'Fixture', content, flags=re.I)
    return re.sub(r'\b(?:bad|good\w*)\b', 'example', content).strip()
