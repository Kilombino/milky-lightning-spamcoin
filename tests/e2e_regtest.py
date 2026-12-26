#!/usr/bin/env python3
"""
Prueba de extremo a extremo en regtest con dos nodos Knots BLAKE2b:
  X = "XBT"      (fork activado a altura 150)
  S = "Spamcoin" (fork sin activar)
Historia comun hasta el bloque 120; un mismo UTXO de la semilla aezeed existe en los dos.
Milky construye el PSBT, el codigo del fork de SeedSigner lo firma con la semilla LND,
Milky lo finaliza y se pregunta a cada nodo si lo aceptaria.

Uso: e2e_regtest.py <bitcoind> <dir_trabajo>   (con el venv que tiene seedsigner + embit)
"""
import base64, json, os, shutil, subprocess, sys, time, urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import txbuild
from embit import bip32, script
from embit.networks import NETWORKS
from embit.psbt import PSBT
from seedsigner.models.psbt_parser import PSBTParser
from seedsigner.models.seed import AezeedSeed
from seedsigner.models.settings import SettingsConstants

BITCOIND, WORK = sys.argv[1], sys.argv[2]
ACT = 150
NET = NETWORKS["regtest"]
WORDS = "above judge emerge veteran reform crunch system all snap please shoulder vault hurt city quarter cover enlist swear success suggest drink wagon enrich body".split()


class Node:
    def __init__(self, name, port, rpcport, extra):
        self.name, self.rpcport = name, rpcport
        self.dir = os.path.join(WORK, name)
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir)
        self.p = subprocess.Popen([BITCOIND, "-regtest", f"-datadir={self.dir}", f"-port={port}", f"-rpcport={rpcport}",
                                   "-rpcuser=u", "-rpcpassword=p", "-listen=0", "-connect=0", "-fallbackfee=0.0001",
                                   "-corepolicy=0", "-printtoconsole=0"] + extra)
        for _ in range(120):
            try:
                self.rpc("getblockcount"); return
            except Exception:
                time.sleep(0.5)
        raise SystemExit(f"{name} no arranca")

    def rpc(self, method, *params):
        req = urllib.request.Request(f"http://127.0.0.1:{self.rpcport}/", json.dumps({"id": 1, "method": method, "params": list(params)}).encode(),
                                     {"Authorization": "Basic " + base64.b64encode(b"u:p").decode(), "Content-Type": "application/json"})
        try:
            r = json.load(urllib.request.urlopen(req, timeout=60))
        except urllib.error.HTTPError as e:
            r = json.load(e)
        if r.get("error"):
            raise RuntimeError(r["error"])
        return r["result"]

    def stop(self):
        try: self.rpc("stop")
        except Exception: pass
        self.p.wait(timeout=60)


def accept(node, tx):
    r = node.rpc("testmempoolaccept", [tx.serialize().hex()])[0]
    return r["allowed"], r.get("reject-reason", "")


results = []
def check(name, cond, detail=""):
    results.append(cond)
    print(("PASA  " if cond else "FALLA ") + name + (f"  [{detail}]" if detail else ""))


seed = AezeedSeed(WORDS); assert seed.unlock("")
root = bip32.HDKey.from_seed(seed.seed_bytes)
fp = root.child(0).fingerprint
acct = {t: root.derive(p).to_public() for t, p in (("wpkh", "m/84h/1h/0h"), ("tr", "m/86h/1h/0h"))}
path = {"wpkh": "m/84h/1h/0h", "tr": "m/86h/1h/0h"}
mk = {"wpkh": script.p2wpkh, "tr": script.p2tr}
addr = {t: [mk[t](acct[t].derive([0, i]).key).address(NET) for i in range(3)] for t in acct}
dest = mk["wpkh"](acct["wpkh"].derive([0, 9]).key).address(NET)

X = Node("X", 28444, 28443, [f"-testactivationheight=blake2b@{ACT}", "-minrelaytxfee=0.000001"])
S = Node("S", 28446, 28445, ["-minrelaytxfee=0.000001"])  # sin el fork programado, como la cadena SHA-256
try:
    # historia comun: bloques 1-6 pagan a direcciones de la semilla, luego relleno
    for t in ("wpkh", "tr"):
        for a in addr[t]:
            S.rpc("generatetoaddress", 1, a)
    S.rpc("generatetoaddress", 114, dest)
    for h in range(1, 121):
        X.rpc("submitblock", S.rpc("getblock", S.rpc("getblockhash", h), 0))
    assert X.rpc("getbestblockhash") == S.rpc("getbestblockhash")
    burn = mk["wpkh"](acct["wpkh"].derive([1, 99]).key).address(NET)
    X.rpc("generatetoaddress", 40, burn)   # cruza la activacion
    S.rpc("generatetoaddress", 40, burn)
    info = {n.name: n.rpc("getdeploymentinfo")["deployments"].get("blake2b", {}) for n in (X, S)}
    print("despliegue blake2b:", json.dumps(info))
    check("las cadenas se separan tras el fork", X.rpc("getbestblockhash") != S.rpc("getbestblockhash"),
          f"X={X.rpc('getblockcount')} S={S.rpc('getblockcount')}")

    def utxo(t, i):
        h = {"wpkh": 1, "tr": 4}[t] + i
        blk = S.rpc("getblock", S.rpc("getblockhash", h), 2)
        cb = blk["tx"][0]
        return {"txid": cb["txid"], "vout": 0, "sats": round(cb["vout"][0]["value"] * 1e8), "tipo": t, "ruta": f"0/{i}"}

    def sign_with_seedsigner(psbt, xbt_mode=True):
        p = PSBT.parse(psbt.serialize())
        parser = PSBTParser(p, seed=seed, network=SettingsConstants.REGTEST, xbt_mode=xbt_mode)
        parser.sign()
        return PSBT.parse(PSBTParser.trim(p).serialize()), parser

    for t in ("wpkh", "tr"):
        # dos UTXO elegidos a mano (coin control), 1 sat/vB
        us = [utxo(t, 0), utxo(t, 1)]
        unsigned = txbuild.build_sweep(acct[t], fp, path[t], us, dest, 1.0)
        signed, parser = sign_with_seedsigner(unsigned)
        check(f"{t}: SeedSigner lo reconoce como propio y firma todo con 0x21", parser.all_unified,
              f"comision vista por el firmante {parser.fee_amount} sat")
        tx = txbuild.finalize(signed, unsigned)
        ok, why = accept(X, tx)
        check(f"{t}: XBT acepta la transaccion", ok, why)
        ok, why = accept(S, tx)
        check(f"{t}: Spamcoin la rechaza", not ok, why)
        vs = X.rpc("decoderawtransaction", tx.serialize().hex())["vsize"]
        est = txbuild.estimate_vsize([t, t], [tx.vout[0].script_pubkey])
        check(f"{t}: tamano estimado cubre el real", est >= vs and est - vs < 2, f"estimado {est} real {vs}")

        # por debajo de 1 sat/vB
        unsigned = txbuild.build_sweep(acct[t], fp, path[t], [utxo(t, 2)], dest, 0.2)
        signed, parser = sign_with_seedsigner(unsigned)
        tx = txbuild.finalize(signed, unsigned)
        ok, why = accept(X, tx)
        check(f"{t}: 0,2 sat/vB aceptado por un nodo XBT con minrelaytxfee bajado", ok, f"comision {parser.fee_amount} sat {why}")

    # control: la firma antigua (sin 0x20) del mismo UTXO vale en LAS DOS cadenas
    unsigned = txbuild.build_sweep(acct["wpkh"], fp, path["wpkh"], [utxo("wpkh", 0)], dest, 1.0)
    unsigned.inputs[0].sighash_type = None
    unsigned.sign_with(root)
    ((pub, sig),) = unsigned.inputs[0].partial_sigs.items()
    from embit.transaction import Transaction
    from embit.script import Witness
    legacy = Transaction.parse(unsigned.tx.serialize()); legacy.vin[0].witness = Witness([sig, pub.sec()])
    okx, _ = accept(X, legacy); oks, _ = accept(S, legacy)
    check("control: firma antigua aceptada en XBT y en Spamcoin (replicable)", okx and oks)
    try:
        txbuild.finalize(unsigned)
        check("Milky se niega a finalizar una firma que no es 0x21", False)
    except txbuild.BuildError as e:
        check("Milky se niega a finalizar una firma que no es 0x21", True, str(e))

    # modo Spamcoin: Milky sin 0x21 + SeedSigner con el modo XBT apagado
    for t in ("wpkh", "tr"):
        unsigned = txbuild.build_sweep(acct[t], fp, path[t], [utxo(t, 1)], dest, 0.5, unified=False)
        signed, parser = sign_with_seedsigner(unsigned, xbt_mode=False)
        tx = txbuild.finalize(signed, unsigned, unified=False)
        oks, why = accept(S, tx); okx, _ = accept(X, tx)
        check(f"{t}: modo Spamcoin, UTXO anterior al fork: lo acepta Spamcoin, y tambien XBT (replicable)", oks and okx, why)
        try:
            txbuild.finalize(signed, unsigned, unified=True)
            check(f"{t}: una firma Spamcoin no se finaliza como XBT", False)
        except txbuild.BuildError:
            check(f"{t}: una firma Spamcoin no se finaliza como XBT", True)
    # UTXO nacido en Spamcoin despues del fork: solo existe alli
    new_addr = mk["wpkh"](acct["wpkh"].derive([0, 5]).key).address(NET)
    hnew = S.rpc("generatetoaddress", 1, new_addr)[0]
    S.rpc("generatetoaddress", 100, burn)
    cb = S.rpc("getblock", hnew, 2)["tx"][0]
    u = {"txid": cb["txid"], "vout": 0, "sats": round(cb["vout"][0]["value"] * 1e8), "tipo": "wpkh", "ruta": "0/5"}
    unsigned = txbuild.build_sweep(acct["wpkh"], fp, path["wpkh"], [u], dest, 0.5, unified=False)
    signed, _ = sign_with_seedsigner(unsigned, xbt_mode=False)
    tx = txbuild.finalize(signed, unsigned, unified=False)
    oks, why = accept(S, tx); okx, whyx = accept(X, tx)
    check("modo Spamcoin, UTXO posterior al fork: Spamcoin acepta, XBT no lo tiene", oks and not okx, f"{why} / XBT: {whyx}")

    # emitir de verdad una y minarla en XBT
    us = [utxo("tr", 0)]
    unsigned = txbuild.build_sweep(acct["tr"], fp, path["tr"], us, dest, 1.0)
    signed, _ = sign_with_seedsigner(unsigned)
    tx = txbuild.finalize(signed, unsigned)
    txid = X.rpc("sendrawtransaction", tx.serialize().hex())
    X.rpc("generatetoaddress", 1, burn)
    blk = X.rpc("getblock", X.rpc("getbestblockhash"), 1)
    conf = 1 if txid in blk["tx"] else 0
    still = S.rpc("gettxout", us[0]["txid"], 0) is not None
    check("emitida y confirmada en XBT; el UTXO sigue intacto en Spamcoin", conf >= 1 and still, f"confs {conf}")
finally:
    X.stop(); S.stop()

print(f"\n{sum(results)}/{len(results)} comprobaciones pasan")
sys.exit(0 if all(results) else 1)
