"""Ambiente de teste isolado: banco temporário, sistema simulado e upstream DNS falso."""
import os
import shutil
import tempfile

_TMP = tempfile.mkdtemp(prefix="securedeck-test-")
os.environ["SECUREDECK_DATA_DIR"] = _TMP
os.environ["SECUREDECK_TEST"] = "1"

import pytest  # noqa: E402
from dnslib import QTYPE, RR, A, DNSRecord  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from securedeck import auth  # noqa: E402
from securedeck.app import app  # noqa: E402
from securedeck.modules import dnsfilter  # noqa: E402

ORIGINAL_FORWARD = dnsfilter.DNSFilterService.forward


def fake_forward(self, request: DNSRecord) -> bytes:
    """Upstream simulado: responde 93.184.216.34 para qualquer A."""
    reply = request.reply()
    if request.q.qtype == QTYPE.A:
        reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=300))
    return reply.pack()


@pytest.fixture(scope="session", autouse=True)
def _patch_upstream():
    original = dnsfilter.DNSFilterService.forward
    dnsfilter.DNSFilterService.forward = fake_forward
    yield
    dnsfilter.DNSFilterService.forward = original
    shutil.rmtree(_TMP, ignore_errors=True)


@pytest.fixture()
def client():
    with TestClient(app) as c:
        tok = c.post("/auth/token", json={"api_key": auth.api_key()}).json()["access_token"]
        c.headers.update({"Authorization": f"Bearer {tok}"})
        yield c


def query(name: str, qtype: str = "A") -> DNSRecord:
    port = dnsfilter.service.udp_port()
    assert port, "servidor DNS de teste não iniciou"
    data = DNSRecord.question(name, qtype).send("127.0.0.1", port, timeout=3)
    return DNSRecord.parse(data)
