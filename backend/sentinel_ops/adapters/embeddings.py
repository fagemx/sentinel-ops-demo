"""Multilingual dense embedding providers (zh-TW / EN / JA) for Hybrid RAG.

Provides:
1. `MultilingualHashSemanticEmbedder`: Zero-network, sub-millisecond deterministic
   256-dim dense embedder for `embedded` CI & offline laptop demos. Aligns
   cross-lingual network/security concepts across Traditional Chinese, English,
   and Japanese while faithfully mirroring real dense encoders' lower resolution
   on arbitrary opaque error codes (demonstrating why Hybrid BM25+Vector RRF
   beats Naive Vector-Only RAG).
2. `HttpEmbeddingProvider`: OpenAI-compatible HTTP embedder for live local
   `BAAI/bge-m3` (Ollama / TEI / vLLM) in production.
"""
from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence

import httpx
import numpy as np

# Cross-lingual semantic concept lexicon (zh-TW, EN, JA -> shared semantic axes)
_CONCEPT_LEXICON: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "concept_ssh_bruteforce",
        (
            "ssh",
            "brute",
            "bruteforce",
            "brute-force",
            "failed password",
            "invalid user",
            "auth failure",
            "credential stuffing",
            "暴力",
            "破解",
            "爆破",
            "密碼",
            "登入失敗",
            "認證失敗",
            "ブルートフォース",
            "総当たり",
            "認証失敗",
            "パスワード",
        ),
    ),
    (
        "concept_firewall_block",
        (
            "firewall",
            "block",
            "blacklist",
            "deny",
            "containment",
            "mitigate",
            "封鎖",
            "阻斷",
            "防火牆",
            "黑名單",
            "圍堵",
            "ファイアウォール",
            "遮断",
            "ブロック",
            "アクセス制限",
        ),
    ),
    (
        "concept_netflow_exfil",
        (
            "netflow",
            "ipfix",
            "outbound",
            "exfiltration",
            "exfil",
            "traffic spike",
            "top talkers",
            "data leak",
            "外傳",
            "外洩",
            "異常流量",
            "流量暴增",
            "上行",
            "流量",
            "外部送信",
            "データ流出",
            "トラフィック",
            "急増",
        ),
    ),
    (
        "concept_switch_interface",
        (
            "switch",
            "interface",
            "packet drop",
            "packet loss",
            "crc",
            "duplex",
            "mtu",
            "sfp",
            "transceiver",
            "optical",
            "ethernet",
            "交換器",
            "介面",
            "掉包",
            "封包遺失",
            "光模組",
            "雙工",
            "錯包",
            "スイッチ",
            "インターフェース",
            "パケットロス",
            "ドロップ",
            "光トランシーバ",
            "デュプレックス",
        ),
    ),
    (
        "concept_dynamic_threshold",
        (
            "dynamic threshold",
            "z-score",
            "sigma",
            "baseline",
            "seasonal",
            "anomaly",
            "動態閥值",
            "基線",
            "標準差",
            "偏離",
            "週期性",
            "異常偵測",
            "動的しきい値",
            "ベースライン",
            "異常検知",
        ),
    ),
    (
        "concept_syslog_buffer",
        (
            "syslog",
            "buffer",
            "overflow",
            "queue",
            "ring buffer",
            "collector",
            "日誌",
            "緩衝",
            "溢位",
            "佇列",
            "ログ",
            "バッファ",
            "オーバーフロー",
        ),
    ),
    (
        "concept_ports_protocols",
        (
            "port",
            "tcp",
            "udp",
            "tls",
            "snmp",
            "trap",
            "protocol",
            "埠號",
            "通訊埠",
            "端口",
            "協定",
            "ポート",
            "プロトコル",
        ),
    ),
    (
        "concept_backup_schedule",
        (
            "backup",
            "nightly",
            "scheduled",
            "maintenance",
            "snapshot",
            "備份",
            "排程",
            "例行",
            "維護窗",
            "バックアップ",
            "定期",
        ),
    ),
    (
        "concept_config_drift",
        (
            "config",
            "drift",
            "rollback",
            "change",
            "unauthorized",
            "設定漂移",
            "組態",
            "變更",
            "回滾",
            "還原",
            "設定変更",
            "ドリフト",
            "ロールバック",
        ),
    ),
    (
        "concept_sec_ir_confidential",
        (
            "break-glass",
            "canary",
            "confidential",
            "incident response",
            "escalation",
            "soc",
            "機密",
            "資安主管",
            "緊急應變",
            "通報",
            "金絲雀",
            "機密手順",
            "インシデント対応",
        ),
    ),
    (
        "concept_ddos_attack",
        (
            "ddos",
            "syn flood",
            "volumetric",
            "amplification",
            "分散式阻斷",
            "洪水攻擊",
            "攻撃",
        ),
    ),
)

_OPAQUE_CODE_RE = re.compile(r"\b(?:ERR|SW|FW|CVE|INC|LOG|FLOW|SOP)[-_][A-Z0-9_-]{3,}\b")
_ASCII_WORD_RE = re.compile(r"[a-z]{2,}")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff\u3040-\u30ff]+")
_BM25_ASCII_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


def tokenize_for_bm25(text: str) -> str:
    """Produce a space-separated multilingual token stream for FTS5 / tsvector BM25.

    Preserves exact error codes (`ERR_SYSLOG_BUF_4091`, `SW-PORT-9042`), splits
    sub-tokens, and emits CJK/Japanese bigrams + unigrams so FTS5 handles zh-TW
    and ja queries natively.
    """
    tokens: list[str] = []
    for match in _BM25_ASCII_RE.finditer(text):
        raw = match.group(0).strip("._-")
        if not raw:
            continue
        low = raw.lower()
        tokens.append(low)
        # Also emit sub-parts separated by _ - . for partial matching
        if any(sep in low for sep in ("_", "-", ".")):
            for part in re.split(r"[_.-]+", low):
                if len(part) >= 2:
                    tokens.append(part)

    for match in _CJK_RUN_RE.finditer(text):
        run = match.group(0)
        if len(run) == 1:
            tokens.append(run)
        else:
            for i in range(len(run) - 1):
                tokens.append(run[i : i + 2])
            for ch in run:
                tokens.append(ch)
    return " ".join(tokens)


def extract_error_codes(text: str) -> list[str]:
    """Extract canonical error/CVE/rule codes from text."""
    return sorted({m.group(0).upper() for m in _OPAQUE_CODE_RE.finditer(text.upper())})


class MultilingualHashSemanticEmbedder:
    """Fast, deterministic 256-dim cross-lingual embedder for embedded mode."""

    def __init__(self, dimensions: int = 256) -> None:
        self._dimensions = dimensions

    @property
    def dimensions(self) -> int:
        return self._dimensions

    def _hash_bucket(self, key: str) -> tuple[int, float]:
        digest = hashlib.blake2b(key.encode("utf-8"), digest_size=8).digest()
        val = int.from_bytes(digest[:4], "big")
        idx = val % self._dimensions
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        return idx, sign

    def embed_text(self, text: str) -> list[float]:
        vec = np.zeros(self._dimensions, dtype=np.float64)
        lowered = text.lower()

        # 1. Cross-lingual concept axes (strong semantic bridge across zh-TW / EN / JA)
        for concept_name, phrases in _CONCEPT_LEXICON:
            hits = sum(1 for p in phrases if p in lowered)
            if hits > 0:
                weight = 2.4 * (1.0 + math.log1p(hits))
                # Project concept across 3 orthogonal buckets to reduce hash collision
                for salt in ("a", "b", "c"):
                    idx, sign = self._hash_bucket(f"{concept_name}:{salt}")
                    vec[idx] += sign * weight

        # 2. Strip opaque error codes from dense bag-of-words (models real subword dilution)
        semantic_text = _OPAQUE_CODE_RE.sub(" error code ", text).lower()

        # 3. Natural language English words
        for word in _ASCII_WORD_RE.findall(semantic_text):
            if len(word) <= 2:
                continue
            idx, sign = self._hash_bucket(f"w:{word}")
            vec[idx] += sign * 0.9

        # 4. CJK / Japanese character bigrams
        for run in _CJK_RUN_RE.findall(semantic_text):
            for i in range(len(run) - 1):
                bg = run[i : i + 2]
                idx, sign = self._hash_bucket(f"cjk:{bg}")
                vec[idx] += sign * 0.85

        norm = float(np.linalg.norm(vec))
        if norm > 0.0:
            vec /= norm
        return [round(float(x), 6) for x in vec.tolist()]

    def embed_batch(self, texts: Sequence[str]) -> list[list[float]]:
        return [self.embed_text(t) for t in texts]


def cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    va = np.asarray(a, dtype=np.float64)
    vb = np.asarray(b, dtype=np.float64)
    na = float(np.linalg.norm(va))
    nb = float(np.linalg.norm(vb))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return float(np.dot(va, vb) / (na * nb))


class HttpEmbeddingProvider:
    """OpenAI-compatible HTTP embedder for live local BAAI/bge-m3 endpoints."""

    def __init__(
        self,
        *,
        base_url: str,
        model: str = "BAAI/bge-m3",
        api_key: str = "",
        dimensions: int = 1024,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._api_key = api_key
        self._dimensions = dimensions
        self._timeout = timeout_seconds

    @property
    def dimensions(self) -> int:
        return self._dimensions

    def embed_text(self, text: str) -> list[float]:
        return self.embed_batch([text])[0]

    def embed_batch(self, texts: Sequence[str]) -> list[list[float]]:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        with httpx.Client(timeout=self._timeout) as client:
            resp = client.post(
                f"{self._base_url}/embeddings",
                headers=headers,
                json={"model": self._model, "input": list(texts)},
            )
            resp.raise_for_status()
            data = resp.json()["data"]
            data.sort(key=lambda item: item["index"])
            return [list(map(float, item["embedding"])) for item in data]
