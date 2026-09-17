
import re
import math
import ipaddress
from urllib.parse import urlsplit, parse_qsl

import numpy as np


FEATURE_EXTRACTOR_VERSION = "1.0-artifact-resistant"


SUSPICIOUS_TOKENS = {
    "account",
    "admin",
    "auth",
    "banking",
    "bonus",
    "confirm",
    "credential",
    "login",
    "password",
    "payment",
    "recover",
    "secure",
    "security",
    "signin",
    "support",
    "unlock",
    "update",
    "verify",
    "verification",
    "wallet"
}


SCHEME_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9+.\-]*://"
)


def safe_text(value):
    if value is None:
        return ""
    return str(value).strip()


def strip_explicit_scheme(url):
    """
    Remove explicit scheme so http:// / https:// presence
    cannot directly influence lexical features.
    """

    text = safe_text(url)

    text = SCHEME_RE.sub(
        "",
        text,
        count=1
    )

    while text.startswith("//"):
        text = text[2:]

    return text


def parse_url(url):

    raw = safe_text(url)

    if not raw:
        return urlsplit(
            "http://invalid.local"
        )

    if SCHEME_RE.match(raw):
        parse_target = raw
    else:
        parse_target = (
            "http://" +
            raw.lstrip("/")
        )

    try:
        return urlsplit(parse_target)

    except Exception:
        return urlsplit(
            "http://invalid.local"
        )


def shannon_entropy(text):

    text = safe_text(text)

    if len(text) == 0:
        return 0.0

    counts = {}

    for ch in text:
        counts[ch] = (
            counts.get(ch, 0)
            + 1
        )

    n = len(text)

    return -sum(
        (count / n)
        *
        math.log2(count / n)

        for count
        in counts.values()
    )


def safe_ratio(a, b):

    if b <= 0:
        return 0.0

    return float(a / b)


def longest_run(text, predicate):

    best = 0
    current = 0

    for ch in text:

        if predicate(ch):
            current += 1
            best = max(
                best,
                current
            )

        else:
            current = 0

    return best


def longest_repeated_char_run(text):

    if not text:
        return 0

    best = 1
    current = 1

    for i in range(
        1,
        len(text)
    ):

        if text[i] == text[i - 1]:
            current += 1
            best = max(
                best,
                current
            )

        else:
            current = 1

    return best


def is_ip_hostname(host):

    host = safe_text(host)

    if not host:
        return 0

    try:
        ipaddress.ip_address(
            host.strip("[]")
        )

        return 1

    except Exception:
        return 0


def subdomain_count(
    hostname,
    registrable_domain
):

    hostname = (
        safe_text(hostname)
        .lower()
        .strip(".")
    )

    registrable_domain = (
        safe_text(
            registrable_domain
        )
        .lower()
        .strip(".")
    )

    if (
        not hostname
        or
        not registrable_domain
    ):
        return 0

    if hostname == registrable_domain:
        return 0

    suffix = (
        "." +
        registrable_domain
    )

    if hostname.endswith(suffix):

        prefix = hostname[
            :-len(suffix)
        ]

        return len(
            [
                part
                for part
                in prefix.split(".")
                if part
            ]
        )

    # Fallback only
    labels = [
        p
        for p
        in hostname.split(".")
        if p
    ]

    return max(
        0,
        len(labels) - 2
    )


def extract_url_features(
    url,
    registrable_domain=""
):

    lexical = (
        strip_explicit_scheme(
            url
        )
    )

    parsed = parse_url(url)

    hostname = (
        parsed.hostname or ""
    ).lower()

    path = (
        parsed.path or ""
    )

    query = (
        parsed.query or ""
    )

    fragment = (
        parsed.fragment or ""
    )

    rdomain = (
        safe_text(
            registrable_domain
        )
        .lower()
    )

    if not rdomain:
        # Conservative fallback.
        host_parts = [
            x
            for x
            in hostname.split(".")
            if x
        ]

        if len(host_parts) >= 2:
            rdomain = ".".join(
                host_parts[-2:]
            )
        else:
            rdomain = hostname


    url_len = len(lexical)
    host_len = len(hostname)

    total_digits = sum(
        ch.isdigit()
        for ch
        in lexical
    )

    total_letters = sum(
        ch.isalpha()
        for ch
        in lexical
    )

    special_chars = (
        url_len
        -
        total_digits
        -
        total_letters
    )

    host_digits = sum(
        ch.isdigit()
        for ch
        in hostname
    )

    host_letters = sum(
        ch.isalpha()
        for ch
        in hostname
    )

    labels = [
        x
        for x
        in hostname.split(".")
        if x
    ]

    label_lengths = [
        len(x)
        for x
        in labels
    ]

    tokens = [
        token
        for token
        in re.split(
            r"[^A-Za-z0-9]+",
            lexical.lower()
        )
        if token
    ]

    suspicious_matches = [
        token
        for token
        in tokens
        if token
        in SUSPICIOUS_TOKENS
    ]

    try:
        port = parsed.port
    except Exception:
        port = None

    query_params = []

    if query:

        try:
            query_params = parse_qsl(
                query,
                keep_blank_values=True
            )

        except Exception:
            query_params = []

    percent_encoded = re.findall(
        r"%[0-9A-Fa-f]{2}",
        lexical
    )

    encoded_separators = re.findall(
        r"%(?:2[fF]|3[aA]|40|5[cC])",
        lexical
    )

    path_segments = [
        segment
        for segment
        in path.split("/")
        if segment
    ]

    extension_present = int(
        bool(
            re.search(
                r"/[^/?#]+\.[A-Za-z0-9]{1,8}(?:$|[?#])",
                "/" + path
            )
        )
    )

    features = {

        # ----------------------------------------------------
        # Length structure
        # ----------------------------------------------------

        "url_length":
            url_len,

        "hostname_length":
            host_len,

        "registrable_domain_length":
            len(rdomain),

        "path_length":
            len(path),

        "query_length":
            len(query),

        "fragment_length":
            len(fragment),

        "path_segment_count":
            len(path_segments),

        "query_parameter_count":
            len(query_params),

        "subdomain_count":
            subdomain_count(
                hostname,
                rdomain
            ),


        # ----------------------------------------------------
        # Host structure
        # ----------------------------------------------------

        "hostname_label_count":
            len(labels),

        "hostname_dot_count":
            hostname.count("."),

        "hostname_hyphen_count":
            hostname.count("-"),

        "hostname_digit_count":
            host_digits,

        "hostname_digit_ratio":
            safe_ratio(
                host_digits,
                host_len
            ),

        "hostname_letter_ratio":
            safe_ratio(
                host_letters,
                host_len
            ),

        "max_hostname_label_length":
            max(
                label_lengths,
                default=0
            ),

        "mean_hostname_label_length":
            (
                float(
                    np.mean(
                        label_lengths
                    )
                )
                if label_lengths
                else 0.0
            ),

        "hostname_entropy":
            shannon_entropy(
                hostname
            ),

        "domain_entropy":
            shannon_entropy(
                rdomain
            ),

        "hostname_is_ip":
            is_ip_hostname(
                hostname
            ),

        "hostname_has_punycode":
            int(
                "xn--"
                in hostname
            ),


        # ----------------------------------------------------
        # URL character structure
        # Explicit scheme has ALREADY been removed.
        # ----------------------------------------------------

        "digit_count":
            total_digits,

        "digit_ratio":
            safe_ratio(
                total_digits,
                url_len
            ),

        "letter_count":
            total_letters,

        "letter_ratio":
            safe_ratio(
                total_letters,
                url_len
            ),

        "special_char_count":
            special_chars,

        "special_char_ratio":
            safe_ratio(
                special_chars,
                url_len
            ),

        "dot_count":
            lexical.count("."),

        "hyphen_count":
            lexical.count("-"),

        "underscore_count":
            lexical.count("_"),

        "at_count":
            lexical.count("@"),

        "equal_count":
            lexical.count("="),

        "ampersand_count":
            lexical.count("&"),

        "percent_encoded_count":
            len(
                percent_encoded
            ),

        "encoded_separator_count":
            len(
                encoded_separators
            ),


        # ----------------------------------------------------
        # Component complexity
        # ----------------------------------------------------

        "path_entropy":
            shannon_entropy(
                path
            ),

        "query_entropy":
            shannon_entropy(
                query
            ),

        "has_query":
            int(
                bool(query)
            ),

        "has_fragment":
            int(
                bool(fragment)
            ),

        "has_userinfo":
            int(
                parsed.username
                is not None
            ),

        "has_port":
            int(
                port
                is not None
            ),

        "nonstandard_port":
            int(
                port
                is not None
                and
                port not in {
                    80,
                    443
                }
            ),

        "path_extension_present":
            extension_present,


        # ----------------------------------------------------
        # Lexical risk patterns
        # ----------------------------------------------------

        "suspicious_token_count":
            len(
                suspicious_matches
            ),

        "suspicious_token_unique_count":
            len(
                set(
                    suspicious_matches
                )
            ),

        "suspicious_token_ratio":
            safe_ratio(
                len(
                    suspicious_matches
                ),
                len(tokens)
            ),

        "longest_digit_run":
            longest_run(
                lexical,
                lambda ch:
                    ch.isdigit()
            ),

        "longest_alpha_run":
            longest_run(
                lexical,
                lambda ch:
                    ch.isalpha()
            ),

        "longest_repeated_char_run":
            longest_repeated_char_run(
                lexical
            )
    }


    # Force finite floating representation
    for key, value in list(
        features.items()
    ):

        try:
            value = float(value)
        except Exception:
            value = 0.0

        if not math.isfinite(value):
            value = 0.0

        features[key] = value

    return features


def feature_names():

    dummy = extract_url_features(
        "example.com/a?b=1",
        "example.com"
    )

    return list(
        dummy.keys()
    )
