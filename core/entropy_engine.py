"""
BeaconSentry :: entropy_engine.py
────────────────────────────────────────────────────────────────────────────
Shannon Entropy Engine — DNS Tunneling & Data Exfiltration Detection

WHY THIS EXISTS
    Attackers exfiltrating data over DNS (or running C2 over DNS, e.g.
    iodine, dnscat2, DNSExfiltrator, Cobalt Strike's DNS beacon) must
    smuggle information inside query labels, because that's the only
    field they fully control that's guaranteed to leave the network.
    Encoded/encrypted payloads look nothing like human language: entropy
    is the mathematical fingerprint of that difference.

    Human label:   "www"                       -> ~1.5 bits/char
    Human label:   "prod-api-eu-west-1"         -> ~3.3 bits/char
    Exfil label:   "f8a91cbe7710eae1998ecf8427e" -> ~3.8-4.0 bits/char

MITRE ATT&CK MAPPING
    T1071.004  Application Layer Protocol: DNS
    T1048.003  Exfiltration Over Alternative Protocol (Non-C2, e.g. DNS)
    T1568.002  Dynamic Resolution: Domain Generation Algorithms

DESIGN PRINCIPLE
    Entropy ALONE is not enough — CDNs, S3 buckets, and cache-busting
    subdomains are also high-entropy and are constantly false-positived
    on by naive detectors. BeaconSentry combines FIVE independent weak
    signals into one composite score, which is far harder for an
    attacker to evade than tuning around a single static threshold:

        1. Raw + normalized Shannon entropy of the target label
        2. Character-class anomalies (hex ratio, consonant runs)
        3. Structural anomalies (subdomain depth)
        4. Adaptive statistical deviation (z-score vs. THIS domain's
           own learned baseline — self-calibrating per network)
        5. Query frequency within a sliding window ("drip" pattern —
           a single high-entropy query is usually noise; twenty to the
           same domain in two minutes is not)

Author: BeaconSentry Project · License: MIT
"""

from __future__ import annotations

import itertools
import math
import time
import logging
from collections import deque, defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Deque, Dict, List, Optional, Tuple

logger = logging.getLogger("beaconsentry.entropy")


# ─────────────────────────────────────────────────────────────────────────
# Tunables — starting points only. The AdaptiveBaseline (below) self-
# calibrates per root-domain rather than relying on these alone, since
# entropy distributions vary a lot between networks.
# ─────────────────────────────────────────────────────────────────────────
SHANNON_ENTROPY_ALERT_THRESHOLD = 3.5      # bits/char — candidate
SHANNON_ENTROPY_CRITICAL_THRESHOLD = 4.0   # bits/char — high confidence
MIN_LABEL_LENGTH_FOR_SCORING = 8           # ignore short labels ("www","api")
MAX_NORMAL_SUBDOMAIN_DEPTH = 4             # more labels than this is unusual
TUNNELING_WINDOW_SECONDS = 120             # sliding window for drip detection
TUNNELING_QUERY_COUNT_THRESHOLD = 20       # queries/window to flag as drip


class DetectionSeverity(Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class EntropyAlert:
    """A single structured detection event emitted by the engine."""
    timestamp: float
    query: str
    root_domain: str
    subdomain_label: str
    entropy: float
    severity: DetectionSeverity
    reason: str
    mitre_ttp: List[str] = field(default_factory=list)
    metadata: Dict = field(default_factory=dict)

    def to_dict(self) -> Dict:
        return {
            "timestamp": self.timestamp,
            "query": self.query,
            "root_domain": self.root_domain,
            "subdomain_label": self.subdomain_label,
            "entropy": round(self.entropy, 3),
            "severity": self.severity.value,
            "reason": self.reason,
            "mitre_ttp": self.mitre_ttp,
            "metadata": self.metadata,
        }


# ─────────────────────────────────────────────────────────────────────────
# Core math
# ─────────────────────────────────────────────────────────────────────────
def shannon_entropy(data: str) -> float:
    """
    Shannon entropy in bits/character.

        H(X) = -sum( p(x) * log2(p(x)) )   over each unique character x

    Range: [0.0, log2(alphabet_size_used)]. Empty string -> 0.0.
    """
    if not data:
        return 0.0

    length = len(data)
    frequency: Dict[str, int] = defaultdict(int)
    for char in data:
        frequency[char] += 1

    entropy = 0.0
    for count in frequency.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def normalized_entropy(data: str) -> float:
    """
    Entropy normalized to [0.0, 1.0] against the theoretical maximum for a
    string of this length (log2(len)). Lets you compare labels of very
    different lengths on one consistent scale.
    """
    if len(data) <= 1:
        return 0.0
    theoretical_max = math.log2(len(data))
    if theoretical_max == 0:
        return 0.0
    return min(shannon_entropy(data) / theoretical_max, 1.0)


def hex_ratio(data: str) -> float:
    """Fraction of characters that are valid hex digits — base16/hex-encoded
    exfil payloads score near 1.0; natural words score much lower."""
    if not data:
        return 0.0
    hexset = set("0123456789abcdefABCDEF")
    return sum(1 for c in data if c in hexset) / len(data)


def digit_ratio(data: str) -> float:
    if not data:
        return 0.0
    return sum(1 for c in data if c.isdigit()) / len(data)


def consonant_run_score(data: str) -> float:
    """
    English (and most human-crafted subdomains) rarely stack more than
    2-3 consonants in a row. Base32/hex/base64 blobs frequently do,
    because they aren't constrained by phonotactics at all. Returns the
    longest consonant run, normalized by string length.
    """
    vowels = set("aeiouAEIOU")
    longest = current = 0
    for ch in data:
        if ch.isalpha() and ch not in vowels:
            current += 1
            longest = max(longest, current)
        elif ch.isalpha():
            current = 0
        # digits don't reset the run — encoded blobs freely mix digits + consonants
    return longest / max(len(data), 1)


# ─────────────────────────────────────────────────────────────────────────
# Domain parsing helpers
# ─────────────────────────────────────────────────────────────────────────
def split_labels(fqdn: str) -> List[str]:
    return [lbl for lbl in fqdn.strip(".").lower().split(".") if lbl]


def extract_root_domain(fqdn: str) -> str:
    """
    Naive eTLD+1 extraction (domain.tld). Multi-part TLDs (co.uk, com.au)
    aren't handled precisely here — swap in `tldextract` for production
    accuracy. Kept dependency-free deliberately for this Phase 1 module.
    """
    labels = split_labels(fqdn)
    if len(labels) < 2:
        return fqdn.lower()
    return ".".join(labels[-2:])


# ─────────────────────────────────────────────────────────────────────────
# Adaptive, self-calibrating baseline (Welford's online algorithm —
# O(1) memory, numerically stable, no need to store full history)
# ─────────────────────────────────────────────────────────────────────────
class _WelfordStats:
    __slots__ = ("n", "mean", "m2")

    def __init__(self) -> None:
        self.n = 0
        self.mean = 0.0
        self.m2 = 0.0

    def update(self, x: float) -> None:
        self.n += 1
        delta = x - self.mean
        self.mean += delta / self.n
        delta2 = x - self.mean
        self.m2 += delta * delta2

    @property
    def stddev(self) -> float:
        variance = self.m2 / self.n if self.n > 1 else 0.0
        return math.sqrt(variance)

    def z_score(self, x: float) -> float:
        sd = self.stddev
        return 0.0 if sd == 0 else (x - self.mean) / sd


class AdaptiveBaseline:
    """
    Maintains a rolling, self-learning 'normal entropy' profile per root
    domain. Networks differ wildly (a dev shop hitting S3/CDN hashes all
    day has a naturally higher baseline than a corporate LAN) — a single
    hardcoded threshold either misses attacks or drowns you in false
    positives. This lets each domain earn its own baseline over time.
    """

    def __init__(self, min_samples_before_scoring: int = 30) -> None:
        self._stats: Dict[str, _WelfordStats] = defaultdict(_WelfordStats)
        self.min_samples = min_samples_before_scoring

    def observe(self, root_domain: str, entropy: float) -> Optional[float]:
        """Feed a sample; returns a z-score once the baseline is mature
        enough to be meaningful (else None — still warming up)."""
        stats = self._stats[root_domain]
        z = stats.z_score(entropy) if stats.n >= self.min_samples else None
        stats.update(entropy)
        return z


class QueryFrequencyTracker:
    """
    Tracks how many queries a (src_ip, root_domain) pair has made within
    a sliding window. Real DNS-tunneling tools issue MANY sequential
    queries to drip data out in small chunks — one high-entropy query is
    often benign; twenty in two minutes to the same domain is not.
    """

    def __init__(self, window_seconds: int = TUNNELING_WINDOW_SECONDS) -> None:
        self.window_seconds = window_seconds
        self._events: Dict[Tuple[str, str], Deque[float]] = defaultdict(deque)

    def record(self, src_ip: str, root_domain: str, ts: float) -> int:
        key = (src_ip, root_domain)
        dq = self._events[key]
        dq.append(ts)
        cutoff = ts - self.window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        return len(dq)


# ─────────────────────────────────────────────────────────────────────────
# Main engine
# ─────────────────────────────────────────────────────────────────────────
class DNSEntropyEngine:
    """
    Feed it DNS query events; it emits EntropyAlert objects for
    suspicious subdomains, combining the five signals described in the
    module docstring into one composite 0-100 suspicion score.
    """

    def __init__(
        self,
        entropy_alert_threshold: float = SHANNON_ENTROPY_ALERT_THRESHOLD,
        entropy_critical_threshold: float = SHANNON_ENTROPY_CRITICAL_THRESHOLD,
        window_seconds: int = TUNNELING_WINDOW_SECONDS,
    ) -> None:
        self.entropy_alert_threshold = entropy_alert_threshold
        self.entropy_critical_threshold = entropy_critical_threshold
        self.baseline = AdaptiveBaseline()
        self.frequency = QueryFrequencyTracker(window_seconds)
        self.alerts_emitted = 0

    def analyze_query(
        self,
        query_name: str,
        src_ip: str = "unknown",
        timestamp: Optional[float] = None,
    ) -> Optional[EntropyAlert]:
        ts = timestamp if timestamp is not None else time.time()
        labels = split_labels(query_name)
        if not labels:
            return None

        root_domain = extract_root_domain(query_name)
        # Attackers stuff encoded data into the MOST SPECIFIC (leftmost)
        # label: <encoded-chunk>.exfil.attacker.com
        target_label = labels[0]

        raw_entropy = shannon_entropy(target_label)
        norm_entropy = normalized_entropy(target_label)
        h_ratio = hex_ratio(target_label)
        d_ratio = digit_ratio(target_label)
        consonant_score = consonant_run_score(target_label)
        depth = len(labels)

        z_score = self.baseline.observe(root_domain, raw_entropy)
        freq_count = self.frequency.record(src_ip, root_domain, ts)

        reasons: List[str] = []
        score = 0.0  # composite suspicion score, 0-100

        long_enough = len(target_label) >= MIN_LABEL_LENGTH_FOR_SCORING

        if long_enough and raw_entropy >= self.entropy_critical_threshold:
            score += 40
            reasons.append(f"critical entropy {raw_entropy:.2f} bits/char")
        elif long_enough and raw_entropy >= self.entropy_alert_threshold:
            score += 22
            reasons.append(f"elevated entropy {raw_entropy:.2f} bits/char")

        if long_enough and h_ratio >= 0.9:
            score += 15
            reasons.append(f"hex-encoded-looking label ({h_ratio:.0%} hex chars)")

        if long_enough and consonant_score >= 0.4:
            score += 10
            reasons.append("abnormal consonant run (non-linguistic pattern)")

        if depth > MAX_NORMAL_SUBDOMAIN_DEPTH:
            score += 10
            reasons.append(f"excessive subdomain depth ({depth} labels)")

        if z_score is not None and z_score >= 3.0:
            score += 20
            reasons.append(f"entropy {z_score:.1f} std-dev above domain baseline")

        if freq_count >= TUNNELING_QUERY_COUNT_THRESHOLD:
            score += 25
            reasons.append(
                f"{freq_count} queries to {root_domain} within "
                f"{self.frequency.window_seconds}s (drip pattern)"
            )

        if score == 0:
            return None  # nothing suspicious — don't emit noise

        alert = EntropyAlert(
            timestamp=ts,
            query=query_name,
            root_domain=root_domain,
            subdomain_label=target_label,
            entropy=raw_entropy,
            severity=self._score_to_severity(score),
            reason="; ".join(reasons),
            mitre_ttp=self._map_mitre(freq_count, raw_entropy),
            metadata={
                "src_ip": src_ip,
                "normalized_entropy": round(norm_entropy, 3),
                "hex_ratio": round(h_ratio, 3),
                "digit_ratio": round(d_ratio, 3),
                "subdomain_depth": depth,
                "z_score": round(z_score, 2) if z_score is not None else None,
                "window_query_count": freq_count,
                "composite_score": score,
            },
        )
        self.alerts_emitted += 1
        return alert

    @staticmethod
    def _score_to_severity(score: float) -> DetectionSeverity:
        if score >= 70:
            return DetectionSeverity.CRITICAL
        if score >= 50:
            return DetectionSeverity.HIGH
        if score >= 30:
            return DetectionSeverity.MEDIUM
        return DetectionSeverity.LOW

    @staticmethod
    def _map_mitre(freq_count: int, entropy: float) -> List[str]:
        ttps = ["T1071.004"]  # Application Layer Protocol: DNS
        if freq_count >= TUNNELING_QUERY_COUNT_THRESHOLD:
            ttps.append("T1048.003")  # Exfil over alternative (non-C2) protocol
        if entropy >= SHANNON_ENTROPY_CRITICAL_THRESHOLD:
            ttps.append("T1568.002")  # Dynamic Resolution (DGA-adjacent)
        return ttps


# ─────────────────────────────────────────────────────────────────────────
# Standalone demo — run `python3 entropy_engine.py`, no root/network needed
# ─────────────────────────────────────────────────────────────────────────
def _demo() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    engine = DNSEntropyEngine()

    benign_queries = [
        "www.google.com",
        "api.github.com",
        "mail.protonmail.com",
        "cdn.jsdelivr.net",
        "prod-web-01.internal.corp.local",
    ]
    tunneling_queries = [
        "f8a91cbe7710eae1998ecf8427e.exfil-c2.attacker-domain.net",
        "6a1d9f0033bb887ceeaa1029fd8801.exfil-c2.attacker-domain.net",
        "0091beffac7712decc9013ff7e621.exfil-c2.attacker-domain.net",
    ]

    print("=== Benign traffic ===")
    for q in benign_queries:
        alert = engine.analyze_query(q, src_ip="10.0.0.15")
        status = f"ALERT: {alert.severity.value}" if alert else "clean"
        print(f"  {q:45s} -> {status}")

    print("\n=== Simulated DNS-tunneling burst (25 queries, same source) ===")
    for i, q in enumerate(itertools.islice(itertools.cycle(tunneling_queries), 25)):
        alert = engine.analyze_query(q, src_ip="10.0.0.99", timestamp=time.time() + i)
        if alert:
            print(
                f"  [{alert.severity.value:8s}] {alert.query[:48]:48s} "
                f"score={alert.metadata['composite_score']:>3} "
                f"ttp={alert.mitre_ttp}"
            )

    print(f"\nTotal alerts emitted: {engine.alerts_emitted}")


if __name__ == "__main__":
    _demo()
