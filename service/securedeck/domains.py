"""Utilitários de nomes de domínio e listas de categorias mantidas no projeto."""
from __future__ import annotations

import re

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")

# Sufixos públicos compostos mais comuns (subconjunto da Public Suffix List)
MULTI_SUFFIXES = {
    "com.br", "net.br", "org.br", "gov.br", "edu.br", "art.br", "blog.br", "eco.br", "ind.br", "inf.br",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp",
    "com.ar", "com.mx", "com.co", "com.pe", "com.tr", "com.cn", "com.hk", "com.tw", "co.in", "co.kr",
    "co.za", "com.sg", "com.my", "co.nz", "com.pt", "com.es", "com.pl", "com.ua", "com.ru",
    "blogspot.com", "github.io", "herokuapp.com", "vercel.app", "netlify.app", "pages.dev", "web.app",
    "firebaseapp.com", "azurewebsites.net", "cloudfront.net", "appspot.com", "workers.dev",
}


def normalize(name: str) -> str:
    return name.strip().rstrip(".").lower()


def is_valid(domain: str) -> bool:
    return bool(_DOMAIN_RE.match(domain))


def parents(domain: str):
    """'a.b.example.com' -> a.b.example.com, b.example.com, example.com, com"""
    parts = domain.split(".")
    for i in range(len(parts)):
        yield ".".join(parts[i:])


def split_registrable(domain: str) -> tuple[str, str, str]:
    """Retorna (subdomínios, rótulo registrável, sufixo). Ex.: login.paypa1.com.br -> ('login', 'paypa1', 'com.br')."""
    parts = domain.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIXES:
        suffix, label, sub = ".".join(parts[-2:]), parts[-3], parts[:-3]
    elif len(parts) >= 2:
        suffix, label, sub = parts[-1], parts[-2], parts[:-2]
    else:
        return "", domain, ""
    return ".".join(sub), label, suffix


def registrable(domain: str) -> str:
    _, label, suffix = split_registrable(domain)
    return f"{label}.{suffix}" if suffix else label


def is_local_name(domain: str) -> bool:
    """Nomes que nunca devem ser filtrados (rede local, reverso de IP privado)."""
    if "." not in domain:
        return True
    if domain.endswith((".local", ".lan", ".home", ".internal", ".localdomain", ".home.arpa", ".localhost")):
        return True
    if domain.endswith(".in-addr.arpa") or domain.endswith(".ip6.arpa"):
        return True
    return domain in ("localhost", "wpad")


def matches(domain: str, entries: set[str]) -> str | None:
    """Retorna a entrada que cobre o domínio (ele próprio ou um domínio pai)."""
    for p in parents(domain):
        if p in entries:
            return p
    return None


# ---------------------------------------------------------------------------
# Categorias usadas pelos perfis e pelo Focus Mode (bloqueio de domínio + subdomínios)

SOCIAL = {
    "facebook.com", "fb.com", "fbcdn.net", "facebook.net", "messenger.com", "instagram.com", "cdninstagram.com",
    "twitter.com", "x.com", "twimg.com", "t.co", "tiktok.com", "tiktokcdn.com", "tiktokv.com", "byteoversea.com",
    "snapchat.com", "sc-cdn.net", "reddit.com", "redd.it", "redditmedia.com", "redditstatic.com",
    "pinterest.com", "pinimg.com", "tumblr.com", "linkedin.com", "licdn.com", "threads.net", "bsky.app",
    "kwai.com", "kwai.net", "9gag.com", "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
    "whatsapp.com", "whatsapp.net", "web.whatsapp.com", "telegram.org", "t.me", "web.telegram.org",
    "quora.com", "vk.com", "weibo.com",
}

STREAMING = {
    "youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com",
    "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net",
    "twitch.tv", "twitchcdn.net", "jtvnw.net", "ttvnw.net", "primevideo.com", "aiv-cdn.net",
    "disneyplus.com", "disney-plus.net", "dssott.com", "bamgrid.com", "max.com", "hbomax.com",
    "globoplay.globo.com", "globo.com", "g1.globo.com", "spotify.com", "scdn.co", "deezer.com",
    "crunchyroll.com", "paramountplus.com", "starplus.com", "kick.com", "vimeo.com",
}

# Distrações padrão do Focus Mode (editável na tela Focus Mode)
FOCUS_DEFAULT = [
    "facebook.com", "instagram.com", "twitter.com", "x.com", "tiktok.com", "youtube.com", "netflix.com",
    "twitch.tv", "reddit.com", "9gag.com", "discord.com", "globo.com", "uol.com.br", "terra.com.br",
    "whatsapp.com", "telegram.org",
]

# Famílias de domínios: um site popular usa vários domínios (vídeo, imagens, API). Bloquear só o
# principal deixa a página já aberta funcionando (ex.: vídeos do YouTube vêm de googlevideo.com).
# Quando o domínio principal está numa lista de bloqueio, os demais da família entram junto.
FAMILIES = {
    "youtube.com": {"youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com", "youtubei.googleapis.com",
                    "youtube.googleapis.com", "yt3.ggpht.com", "yt4.ggpht.com", "youtubekids.com"},
    "facebook.com": {"fb.com", "fbcdn.net", "facebook.net", "fbsbx.com", "messenger.com"},
    "instagram.com": {"cdninstagram.com", "ig.me"},
    "twitter.com": {"x.com", "twimg.com", "t.co"},
    "x.com": {"twitter.com", "twimg.com", "t.co"},
    "tiktok.com": {"tiktokcdn.com", "tiktokv.com", "tiktokcdn-us.com", "ttwstatic.com", "byteoversea.com", "ibytedtos.com"},
    "netflix.com": {"nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"},
    "twitch.tv": {"twitchcdn.net", "jtvnw.net", "ttvnw.net", "twitchsvc.net"},
    "reddit.com": {"redd.it", "redditmedia.com", "redditstatic.com", "reddituploads.com"},
    "discord.com": {"discord.gg", "discordapp.com", "discordapp.net", "discord.media"},
    "whatsapp.com": {"whatsapp.net", "wa.me"},
    "telegram.org": {"t.me", "telegram.me"},
    "9gag.com": {"9cache.com"},
    "pinterest.com": {"pinimg.com"},
    "linkedin.com": {"licdn.com"},
    "snapchat.com": {"sc-cdn.net", "snapkit.com"},
    "spotify.com": {"scdn.co", "spotifycdn.com"},
    "primevideo.com": {"aiv-cdn.net", "aiv-delivery.net"},
    "disneyplus.com": {"disney-plus.net", "dssott.com", "bamgrid.com"},
}


def with_families(entries: set[str]) -> set[str]:
    """Acrescenta os domínios da mesma família (ver FAMILIES) a um conjunto de bloqueio."""
    out = set(entries)
    for e in entries:
        out |= FAMILIES.get(e, set())
    return out


# Endpoints públicos de DNS-over-HTTPS usados por navegadores para contornar o DNS do sistema.
# São bloqueados para garantir que toda resolução passe pelo SecureDeck.
DOH_BYPASS = {
    "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "chrome.cloudflare-dns.com",
    "doh.opendns.com", "dns.quad9.net", "dns11.quad9.net", "doh.cleanbrowsing.org", "dns.nextdns.io",
    "doh.mullvad.net", "dns.adguard-dns.com", "dns.adguard.com", "doh.dns.sb", "dns.alidns.com",
}

# Domínio canário do Firefox: NXDOMAIN faz o Firefox desativar o DoH automático.
FIREFOX_CANARY = "use-application-dns.net"

TRACKER_HINTS = ("track", "analytic", "telemetry", "metric", "pixel", "stats", "beacon", "collect",
                 "insight", "tagmanager", "segment", "mixpanel", "hotjar", "clarity", "scorecard", "doubleclick")


def ad_or_tracker(domain: str) -> str:
    return "trackers" if any(h in domain for h in TRACKER_HINTS) else "ads"
