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
    'object_lookup': r'\.(?:findbyid|fetch|read|get|load|find)\s*\(\s*[a-z_]\w*\s*\)',
    'owner_check': r'owner|fetchowned|readowned|find_for_user',
    'token_parse': r'\.decode\(|read.?claims|parse.?session',
    'token_verification': r'verify|verified',
    'complete_read': r'readall|fetchall|read_all|fetch_all|\.read\(\)',
    'bounded_read': r'readatmost|read_at_most|readnbytes|fetchpage|fetch_page|\.read\(\d',
    'weak_hash_marker': r'\bmd5\b|sha-?1\b',
    'modern_hash_marker': r'sha-?(?:256|384|512)\b',
    'query_value_join': r'(?:select|insert|update|delete)[^\n]+["\x27]\s*\+',
    'query_placeholder': r'(?:select|insert|update|delete)[^\n]+(?:\?|\$\d+)["\x27]',
    'debug_enabled': r'(?:debug(?:-enabled|-mode|-trace)?|verbose-errors|expose-stacktrace)\s*[:=]\s*true',
    'debug_disabled': r'(?:debug(?:-enabled|-mode|-trace)?|verbose-errors|expose-stacktrace)\s*[:=]\s*false',
    'cookie_insecure': r'(?:cookie-secure|secure-flag|secure-cookie|secure)\s*[:=]\s*false|setSecure\s*\(\s*false\s*\)',
    'cookie_secure': r'(?:cookie-secure|secure-flag|secure-cookie|secure)\s*[:=]\s*true|setSecure\s*\(\s*true\s*\)',
    'weak_random': r'\bMath\.random\s*\(|Date\.now\s*\(|performance\.now\s*\(',
    'secure_random': r'crypto\.randomBytes|randomUUID|secrets\.',
    'unsafe_dom_sink': r'innerHTML\s*=|document\.write\s*\(|res\.send\s*\([^)\n]*\+|template\.render\s*\([^)\n]*\+',
    'escaped_output': r'escapeHtml|textContent|createTextNode|template\.render|\{\{',
    'client_controlled_input': r'req\.body\.(?:isAdmin|price|discountApproved|role)\b|if\s*\(\s*req\.body\.isAdmin|const\s+total\s*=\s*req\.body\.price',
    'server_side_validation': r'req\.user\.(?:role|id)|priceOf|approveIfEligible',
    'unsafe_deserialize': r'\bunserialize\s*\(|yaml\.load\s*\(|deserializeObject\s*\(|eval\s*\(',
    'safe_deserialize': r'schema\.parse\s*\(|JSON\.parse\s*\(|safeLoad\s*\(|codec\.decode\s*\(',
    'sensitive_log': r'(?:logger|console|audit)\.\w+\([^)\n]*(?:password|authorization|token)|console\.log\(req\.body\)',
    'sanitized_log': r'(?:logger|console|audit)\.\w+\([^)\n]*(?:sanitize|userId|event|outcome|status|route)',
    'log_concatenation': r'(?:logger|console|audit)\.\w+\([^)\n]*\+',
    'mass_assignment': r'Object\.assign\(\w+,\s*req\.body|\.\.\.req\.body|update\([^)]*,\s*(?:req\.)?body\)|\.(?:role|permissions|isAdmin|ownerId|email)\s*=\s*req\.body\.',
    'field_allowlist': r'pick\(req\.body|toUserDto|pick\([^)]*\[',
    'role_check': r'roles\.(?:assert|require|check)\(|isAdmin|ForbiddenException|@Roles\(',
    'privileged_operation': r'admin\.|exportAll|listUsers|remove\(|listAll|audit\.read',
    'throttle_guard': r'throttler|throttle|TooManyRequests|canAttempt|redeemOnce|rate.?limit',
    'sensitive_flow': r'checkout|sendReset|redeem|otp\.(?:verify|checkCode)',
    'validated_url': r'validateAllowedUrl|allowlist|isAllowedHost|requireHttpsAllowlisted|validatePublicUrl|new URL\s*\(',
    'unvalidated_url': r'(?:http\.get|fetch|axios\.get)\(\s*(?:req\.|body\.|query\.)|proxy\.fetch\(req\.body',
    'inventory_exposure': r'internal/debug|process\.env|exportEnvironment|getLegacyShadowRoutes|oldApi|DeprecatedRoutes',
    'inventory_documented': r'/api/v2/|publicStatus|listPublished|listDocumentedRoutes|apiCatalog|health',
    'third_party_unvalidated': r'response\.json\(\)|\.then\(r\s*=>\s*r\.data\)|partner\.getUser\(|client\.request\(\s*req\.body',
    'third_party_validated': r'partnerSchema\.parse|validatePartnerPayload|AbortSignal\.timeout|timeout:\s*\d+|schema\.parse\(data',
    'outdated_dependency': r'"request"\s*:|"lodash"\s*:\s*"4\.17\.1[0-9]"|"axios"\s*:\s*"0\.|"node-fetch"\s*:\s*"2\.|django==[12]\.|requests==2\.20|flask==[01]\.|pyyaml==5\.',
    'current_dependency': r'"undici"\s*:|"lodash"\s*:\s*"4\.17\.21"|"axios"\s*:\s*"1\.|"node-fetch"\s*:\s*"3\.|django==5|requests==2\.32|flask==3|pyyaml==6',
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
