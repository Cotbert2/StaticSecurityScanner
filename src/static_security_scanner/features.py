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


# Señales observables y simétricas para los estados con y sin controles.
# Se entregan como características al clasificador supervisado.
SIGNALS = {
    'object_lookup': r'findbyid\(|\.fetch\(|\.read\(ref|\.get\(ref|storage\.load\(|drafts\.find\(',
    'owner_check': r'owner|fetchowned|readowned|find_for_user',
    'token_parse': r'\.decode\(|read.?claims|parse.?session',
    'token_verification': r'verify|verified',
    'complete_read': r'readall|fetchall|read_all|fetch_all|\.read\(\)',
    'bounded_read': r'readatmost|read_at_most|readnbytes|fetchpage|fetch_page|\.read\(\d',
    'weak_hash_marker': r'\bmd5\b|sha-?1\b',
    'modern_hash_marker': r'sha-?(?:256|384|512)\b',
    'query_value_join': r'select[^\n]+["\x27]\s*\+',
    'query_placeholder': r'select[^\n]+\?["\x27]',
    'debug_enabled': r'debug(?:-enabled|-mode)?\s*[:=]\s*true',
    'debug_disabled': r'debug(?:-enabled|-mode)?\s*[:=]\s*false',
}


def structural_signals(texts):
    from collections import Counter
    import re

    return [
        Counter({
            name: int(bool(re.search(pattern, text, flags=re.I)))
            for name, pattern in SIGNALS.items()
        })
        for text in texts
    ]


def scanner_features():
    from sklearn.feature_extraction import DictVectorizer
    from sklearn.pipeline import FeatureUnion, make_pipeline
    from sklearn.preprocessing import FunctionTransformer

    return FeatureUnion([
        ('characters', TfidfVectorizer(
            preprocessor=clean_content, analyzer='char', ngram_range=(3, 5),
            max_features=10000, sublinear_tf=True,
        )),
        ('structure', make_pipeline(
            FunctionTransformer(structural_signals, validate=False),
            DictVectorizer(),
        )),
    ])
