import importlib.util, json, sys
from pathlib import Path
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here))
spec = importlib.util.spec_from_file_location("tf", here / "testar-firewall.py"); tf = importlib.util.module_from_spec(spec); spec.loader.exec_module(tf)
from validar import dns
ip = [i for i in dns("portquiz.net")[0] if i != "0.0.0.0"][0]
rules = {n: r for n, r in tf.windows_rules().items() if "Teste UI" in n}
res = {"regras_windows": rules, **{str(p): tf.fw_probe(ip, p) for p in (8080, 8081, 9000, 9005, 9010, 9011, 443)}}
(here.parent / "logs" / "verificar-ui.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
