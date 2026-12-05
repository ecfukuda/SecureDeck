"""Threat Detection (RF04) — pipeline de três estágios do TCC, ampliado.

1. Reputação: listas Phishing Army (PhishTank, OpenPhish...) e Abuse.ch URLhaus — O(1).
2. Entropia de Shannon do rótulo registrável — detecta nomes gerados por DGA.
3. Distância de Levenshtein + normalização de homóglifos contra marcas conhecidas.
Mais: TLD suspeito, palavras-chave de phishing, profundidade de subdomínio e
estrutura incomum. Pontuação 0–100; >= 60 bloqueia (is_threat), 40–59 é registrado como suspeito.
"""
from __future__ import annotations

import json
import math
import threading
import time
from collections import Counter, OrderedDict
from datetime import datetime, timezone

import httpx

from .. import syslog
from ..db import db
from ..domains import registrable, split_registrable
from ..events import broker

BLOCK_THRESHOLD = 60
SUSPICIOUS_THRESHOLD = 40

# Marca -> domínios registráveis oficiais (além de <marca>.<qualquer TLD>)
BRANDS: dict[str, set[str]] = {
    "paypal": {"paypalobjects.com", "paypal-community.com"}, "amazon": {"amazonaws.com", "amazon-adsystem.com"},
    "google": {"googleapis.com", "googleusercontent.com", "googlevideo.com", "google-analytics.com"},
    "microsoft": {"microsoftonline.com", "microsoftonline-p.com", "microsoftstore.com", "s-microsoft.com"}, "outlook": set(), "office": {"office365.com", "officeapps.live.com"},
    "apple": {"apple-dns.net", "apple-cloudkit.com", "cdn-apple.com", "mzstatic.com", "aaplimg.com", "apple.news"}, "icloud": {"icloud-content.com"}, "netflix": set(),
    "facebook": set(), "instagram": set(), "whatsapp": set(), "linkedin": set(), "hotmail": set(),
    "yahoo": set(), "dropbox": {"dropboxusercontent.com"}, "adobe": {"adobelogin.com"}, "steamcommunity": set(),
    "steampowered": set(), "epicgames": set(), "roblox": set(), "discord": {"discordapp.com", "discordapp.net"},
    "twitter": set(), "binance": set(), "coinbase": set(), "metamask": set(), "blockchain": set(),
    "spotify": set(), "ebay": set(), "aliexpress": set(), "shopee": set(), "mercadolivre": {"mercadolibre.com"},
    "mercadopago": set(), "nubank": set(), "bradesco": set(), "itau": set(), "santander": set(), "caixa": set(),
    "bancodobrasil": {"bb.com.br"}, "banrisul": set(), "sicredi": set(), "sicoob": set(), "picpay": set(),
    "magazineluiza": {"magalu.com"}, "americanas": set(), "casasbahia": set(), "correios": set(), "serasa": set(),
    "detran": set(), "dhl": set(), "fedex": set(), "wellsfargo": set(), "chase": set(), "bankofamerica": set(),
    "citibank": set(), "mastercard": set(), "americanexpress": set(), "docusign": set(), "wetransfer": set(),
    "github": {"githubusercontent.com", "githubassets.com"}, "openai": set(), "chatgpt": set(), "tiktok": set(),
    "telegram": set(), "riotgames": set(), "battlenet": set(), "blizzard": set(), "playstation": set(),
    "xbox": {"xboxlive.com"}, "nintendo": set(), "mercadolibre": set(), "booking": set(), "airbnb": set(),
}
LEGIT = set().union(*BRANDS.values())

# Sufixos de CDN cujo nome do host é gerado automaticamente pelo provedor (d3otp6i141k5zo.cloudfront.net):
# ali o nome "aleatório" é o normal, então entropia e estrutura não dizem nada sobre golpe.
AUTO_NAMED_SUFFIXES = {"cloudfront.net", "awsglobalaccelerator.com"}

# Domínios de CDN usados como destino de CNAME: o provedor monta o nome repetindo o host do cliente
# (www.linkedin.com.cdn.cloudflare.net, authenticate.riotgames.com.cdn.cloudflare.net). Esses nomes só
# aparecem na cadeia de CNAME de um domínio que o usuário já consultou, e esse domínio original passa
# pela análise normalmente; analisar o nome da CDN só gera falso positivo ("marca no subdomínio").
CDN_ALIAS_DOMAINS = {
    "cloudflare.net", "akamaiedge.net", "edgekey.net", "edgesuite.net", "akamai.net", "akamaihd.net",
    "akamaized.net", "azureedge.net", "azurefd.net", "trafficmanager.net", "fastly.net", "fastlylb.net",
    "edgecastcdn.net", "footprint.net", "llnwd.net", "cdn77.org", "impervadns.net", "incapdns.net",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "work", "buzz", "rest", "cyou",
    "cfd", "sbs", "icu", "monster", "lol", "win", "bid", "loan", "date", "racing", "review", "country", "kim",
    "party", "science", "stream", "download", "gdn", "mom", "bar", "quest", "beauty", "hair", "skin", "boats",
}
KEYWORDS = ("login", "signin", "logon", "verify", "verification", "secure", "account", "update", "confirm",
            "banking", "wallet", "password", "recover", "unlock", "suspend", "billing", "invoice", "prize",
            "gift", "bonus", "promo", "free", "winner", "claim", "reward", "auth", "webscr", "support",
            # golpes em português (bancos, Correios, Receita, entregas)
            "seguranca", "atualiza", "acesso", "cadastro", "desbloque", "senha", "validar", "valida",
            "regulariza", "pagamento", "fatura", "boleto", "premio", "resgate", "token", "entrega", "rastreio")

_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a",
                             "!": "i", "|": "l", "$": "s"})


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def deglyph(label: str) -> str:
    return label.translate(_HOMOGLYPHS).replace("rn", "m").replace("vv", "w")


# Regras de pontuação aplicadas por analyze_domain (exibidas na tela Threat Intelligence)
HEURISTIC_RULES = [
    "high entropy (DGA-like names)",
    "homoglyph substitution (paypa1, g00gle)",
    "brand + extra words (bradesco-atualizacao)",
    "brand in subdomain (paypal.com.login.xyz)",
    "typosquatting — Levenshtein distance",
    "suspicious TLD",
    "phishing keywords",
    "deep subdomains",
    "unusual structure (many hyphens / digits)",
]

# TLDs de marca (".brand"): só a própria empresa pode registrar domínios neles,
# então nunca são imitação (ex.: discovery.roaming.windows.cloud.microsoft).
BRAND_TLDS = {
    "microsoft", "windows", "office", "azure", "bing", "xbox", "skype", "google", "youtube", "gmail",
    "android", "chrome", "play", "apple", "amazon", "aws", "prime", "kindle", "netflix", "samsung",
    "itau", "bradesco", "nubank", "santander", "caixa", "globo", "uol", "dell", "intel", "nvidia",
}


def analyze_domain(domain: str) -> dict:
    """Análise heurística pura (sem rede). Retorna pontuação, gatilhos e métricas."""
    sub, label, suffix = split_registrable(domain)
    reg = f"{label}.{suffix}" if suffix else label
    tld = domain.rsplit(".", 1)[-1]
    score = 0
    tags: list[str] = []
    brand_hit: str | None = None
    entropy = shannon_entropy(label)
    sub_depth = len(sub.split(".")) if sub else 0
    if tld in BRAND_TLDS:
        return {"domain": domain, "registrable": reg, "label": label, "tld": tld, "score": 0,
                "tags": [f"brand TLD .{tld}"], "keywords": [], "brand": None, "entropy": round(entropy, 2),
                "subdomain_depth": sub_depth, "suspicious_tld": False, "is_threat": False}

    if reg in CDN_ALIAS_DOMAINS:
        return {"domain": domain, "registrable": reg, "label": label, "tld": tld, "score": 0,
                "tags": [f"CDN alias ({reg})"], "keywords": [], "brand": None, "entropy": round(entropy, 2),
                "subdomain_depth": sub_depth, "suspicious_tld": False, "is_threat": False}

    auto_named = suffix in AUTO_NAMED_SUFFIXES

    # 2) Entropia (DGA): nomes longos, sem hífen, com dígitos ou poucas vogais
    vowels = sum(ch in "aeiou" for ch in label)
    if (not auto_named and entropy > 3.5 and len(label) >= 10 and "-" not in label
            and (any(ch.isdigit() for ch in label) or vowels / len(label) < 0.3)):
        score += 40
        tags.append("high entropy")

    # 3) Homóglifos / Levenshtein contra marcas (rótulo inteiro e cada parte separada por hífen)
    if reg not in LEGIT and label not in BRANDS:
        flat = label.replace("-", "")
        glyph = deglyph(flat)
        tokens = [t for t in label.split("-") if t]
        has_kw = any(k in domain for k in KEYWORDS)
        for brand in BRANDS:
            if len(brand) < 5:
                # marcas curtas (itau, dhl, ebay, xbox): só contam como palavra inteira no nome,
                # com complemento (itau-seguranca, dhl-entrega) — nunca dentro de outra palavra
                sub_tokens = sub.replace("-", ".").split(".") if sub else []
                if (brand in tokens and len(tokens) > 1) or (brand in sub_tokens and (
                        has_kw or tld in SUSPICIOUS_TLDS)):
                    score += 30  # sozinha não chega a "suspeito"; precisa de outro sinal (TLD, palavra-chave)
                    tags.append(f"brand impersonation: {brand}")
                    brand_hit = brand
                    break
                continue
            # a) substituição de caracteres (paypa1, g00gle, rnicrosoft)
            if glyph == brand and flat != brand:
                score += 60
                tags.append(f"homoglyph: '{label}'→'{brand}'")
                brand_hit = brand
                break
            if brand in glyph and brand not in flat:
                score += 60
                tags.append(f"homoglyph: '{label}' imitates '{brand}'")
                brand_hit = brand
                break
            # b) marca dentro do nome com complemento (bradesco-atualizacao, nubank-seguro)
            if brand in flat and flat != brand and ("-" in label or has_kw):
                score += 40
                tags.append(f"brand impersonation: {brand}")
                brand_hit = brand
                break
            # c) marca no subdomínio de outro domínio (paypal.com.secure-login.xyz)
            # (exige mais um sinal: palavra-chave, TLD suspeito ou "marca.com" no subdomínio,
            #  para não marcar CDNs legítimas como googleads.g.doubleclick.net)
            if sub and brand in sub.replace("-", ".") and (
                    has_kw or tld in SUSPICIOUS_TLDS or f"{brand}.com" in sub):
                score += 40
                tags.append(f"brand in subdomain: {brand}")
                brand_hit = brand
                break
            # d) erro de digitação proposital (amazzon, rnercadolivre) — Levenshtein
            hit = None
            for tok in tokens:
                g = deglyph(tok)
                d = levenshtein(g, brand)
                if 0 < d <= (1 if len(brand) <= 6 else 2) and abs(len(g) - len(brand)) <= 2:
                    hit = (tok, d)
                    break
            if hit:
                weight = 50 if (hit[1] == 1 and len(brand) >= 6) or len(tokens) > 1 else 35
                score += weight
                tags.append(f"typosquatting: '{hit[0]}'≈'{brand}' (dist {hit[1]})")
                brand_hit = brand
                break

    # TLD
    if tld in SUSPICIOUS_TLDS:
        score += 20
        tags.append(f"suspicious TLD .{tld}")

    # Palavras-chave
    found = [k for k in KEYWORDS if k in domain]
    if found:
        score += 25 if len(found) >= 2 else 15
        tags.append("suspicious keywords")

    # Estrutura
    if sub_depth >= 4:
        score += 10
        tags.append("deep subdomains")
    digits = sum(ch.isdigit() for ch in label)
    if not auto_named and (label.count("-") >= 3 or (len(label) >= 8 and digits / len(label) > 0.3)):
        score += 10
        tags.append("unusual structure")

    score = min(score, 100)
    return {
        "domain": domain,
        "registrable": reg,
        "label": label,
        "tld": tld,
        "score": score,
        "tags": tags,
        "keywords": found,
        "brand": brand_hit,
        "entropy": round(entropy, 2),
        "subdomain_depth": sub_depth,
        "suspicious_tld": tld in SUSPICIOUS_TLDS,
        "is_threat": score >= BLOCK_THRESHOLD,
    }


_RECORD_LOCK = threading.Lock()


class ThreatEngine:
    def __init__(self) -> None:
        self._cache: "OrderedDict[str, dict]" = OrderedDict()
        self._lock = threading.Lock()
        self._rdap: dict[str, dict] = {}

    def analyze(self, domain: str) -> dict:
        with self._lock:
            hit = self._cache.get(domain)
            if hit is not None:
                self._cache.move_to_end(domain)
                return hit
        result = analyze_domain(domain)
        with self._lock:
            self._cache[domain] = result
            if len(self._cache) > 50000:
                self._cache.popitem(last=False)
        return result

    @staticmethod
    def classify(analysis: dict, feed: str | None) -> tuple[str, int]:
        """Tipo e confiança finais combinando feeds e heurística."""
        score = analysis["score"]
        if feed == "malware":
            return "MALWARE", max(score, 99)
        if feed == "phishing":
            return "PHISHING", max(score, 95)
        if analysis["brand"]:
            return "PHISHING", score
        return "SUSPICIOUS", score

    def record(self, domain: str, ttype: str, score: int, analysis: dict, sources: list[str], action: str,
               client: str | None = None) -> None:
        """Registra/atualiza a ameaça no SQLite e emite alerta em tempo real (RF10)."""
        now = time.time()
        tags = list(analysis.get("tags", []))
        for s in sources:
            if s.startswith("feed:"):
                tags.append(s[5:])
        # várias consultas DNS simultâneas ao mesmo domínio chegam em threads diferentes:
        # o "procura e insere" precisa ser atômico, senão a segunda bate no UNIQUE(domain)
        with _RECORD_LOCK:
            tid, new = self._upsert(domain, ttype, score, tags, analysis, sources, action, client, now)
        if new:
            level = "CRIT" if ttype == "MALWARE" else "WARN"
            verb = "blocked" if action == "BLOCKED" else "flagged"
            syslog.log(level, "threat", f"{ttype.title()} domain {verb}: {domain} (score {score})")
        broker.publish_threadsafe("threat", {
            "id": tid, "domain": domain, "type": ttype, "score": score, "action": action, "new": new,
            "time": datetime.now().strftime("%H:%M:%S"),
        })

    def _upsert(self, domain, ttype, score, tags, analysis, sources, action, client, now) -> tuple[int, bool]:
        row = db.one("SELECT id FROM threats WHERE domain = ?", (domain,))
        if row:
            db.execute("UPDATE threats SET last_seen = ?, attempts = attempts + 1, score = ?, type = ?, action = ?, "
                       "client = COALESCE(?, client) WHERE id = ?", (now, score, ttype, action, client, row["id"]))
            return row["id"], False
        cur = db.execute(
            "INSERT INTO threats(first_seen, last_seen, domain, type, score, tags, brand, sources, analysis, action, client) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (now, now, domain, ttype, score, json.dumps(tags), analysis.get("brand"), json.dumps(sources),
             json.dumps(analysis), action, client),
        )
        return cur.lastrowid, True

    def reevaluate_stored(self) -> list[str]:
        """Reavalia alertas antigos só da heurística com o detector atual.

        Alertas gravados por uma versão anterior que hoje não passariam do limite de "suspeito"
        (ex.: store-images.s-microsoft.com antes de a Microsoft Store entrar na lista oficial)
        saem do painel, para ele mostrar só ameaças que o SecureDeck de fato considera ameaça.
        Ameaças vindas de listas (feeds) e marcações do usuário não são tocadas."""
        removed = []
        for row in db.all("SELECT id, domain, sources FROM threats WHERE false_positive = 0"):
            try:
                sources = json.loads(row["sources"] or "[]")
            except ValueError:
                continue
            if sources != ["heuristic"]:
                continue
            if analyze_domain(row["domain"])["score"] < SUSPICIOUS_THRESHOLD:
                db.execute("DELETE FROM threats WHERE id = ?", (row["id"],))
                removed.append(row["domain"])
        if removed:
            syslog.log("INFO", "threat", "Outdated alerts removed after detector update: " + ", ".join(removed))
        return removed

    # ------------------------------------------------------------------
    def rdap_age_days(self, domain: str) -> dict:
        """Idade do registro via RDAP (rdap.org). Resultado em cache por domínio registrável."""
        reg = registrable(domain)
        if reg in self._rdap:
            return self._rdap[reg]
        info: dict = {"registered": None, "age_days": None, "error": None}
        try:
            with httpx.Client(timeout=6, follow_redirects=True) as c:
                r = c.get(f"https://rdap.org/domain/{reg}")
            if r.status_code == 404:
                info["error"] = "not found in RDAP"
            else:
                r.raise_for_status()
                for ev in r.json().get("events", []):
                    if ev.get("eventAction") == "registration":
                        dt = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                        info["registered"] = dt.date().isoformat()
                        info["age_days"] = (datetime.now(timezone.utc) - dt).days
                        break
        except Exception as e:  # noqa: BLE001
            info["error"] = str(e)[:120]
        self._rdap[reg] = info
        return info


engine = ThreatEngine()
