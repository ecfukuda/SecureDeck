"""Salva um retrato (somente leitura) dos dados reais que a interface mostra, para gerar prints."""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from validar import Api
api = Api()
paths = ['/status','/quick','/stats/summary','/dns/log?limit=50','/logs?limit=50','/network/stats','/network/history',
         '/adblock/stats','/adblock/lists','/adblock/custom','/adblock/top-blocked','/dns/settings','/dns/system',
         '/threat/events','/threat/events?limit=500','/threat/stats','/firewall/status','/firewall/rules',
         '/firewall/profiles','/focus/status','/focus/domains','/focus/stats','/focus/history?period=week',
         '/focus/history?period=today','/focus/history?period=month','/health']
snap = {p: api.c.get(p).json() for p in paths}
out = Path(__file__).resolve().parents[1] / "logs" / "snapshot-ui.json"
out.write_text(json.dumps(snap, ensure_ascii=False), encoding="utf-8")
print("ok", out)
