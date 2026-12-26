"""Ciclo de la interfaz web sin red: preparar -> QR -> SeedSigner (codigo del fork) -> revisar.
Ejecutar con el venv que tiene seedsigner:  python tests/test_web.py"""
import base64, io, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from PIL import Image
from embit import bip32, script
from embit.networks import NETWORKS
from embit.psbt import PSBT
import scan, web
from seedsigner.models.decode_qr import DecodeQR, DecodeQRStatus
from seedsigner.models.psbt_parser import PSBTParser
from seedsigner.models.seed import AezeedSeed
from seedsigner.models.settings import SettingsConstants

WORDS = "above judge emerge veteran reform crunch system all snap please shoulder vault hurt city quarter cover enlist swear success suggest drink wagon enrich body".split()
seed = AezeedSeed(WORDS); assert seed.unlock("")
root = bip32.HDKey.from_seed(seed.seed_bytes)
fp = root.child(0).fingerprint.hex()
acct = root.derive("m/84h/0h/0h").to_public()
xpub = acct.to_base58()
N = 5
rows = [{"tipo": "wpkh", "ruta": f"0/{i}", "direccion": script.p2wpkh(acct.derive([0, i]).key).address(NETWORKS["main"]),
         "txid": f"{i+1:02x}" * 32, "vout": i, "sats": 50_000 + i, "altura": 900_000,
         "clase": "AMBAS" if i < 4 else "SOLO-SPAMCOIN (nuevo)", "nota": ""} for i in range(N)]
scan.collect = lambda key, types, gap=30: ({"xbt": 1, "spm": 1}, [r for r in rows if r["tipo"] in types], N)
dest = rows[0]["direccion"]
ops = [f"{r['txid']}:{r['vout']}" for r in rows]
ok = []
def check(name, cond):
    ok.append(cond); print(("PASA  " if cond else "FALLA ") + name)
def fails(fn, *a):
    try: fn(*a); return False
    except web.Fallo: return True

def via_qr(frames):
    d = DecodeQR()
    for _ in range(3):
        for f in frames:
            img = Image.open(io.BytesIO(base64.b64decode(f.split(",", 1)[1]))).convert("RGB")
            d.add_image(img)
            if d.is_complete: return d.get_psbt()
    return None

for cadena, xbt_mode in (("xbt", True), ("spm", False)):
    req = {"xpub": xpub, "huella": fp, "destino": dest, "fee": "0,5", "cadena": cadena, "utxos": ops[:4]}
    p = web.api_preparar(req)
    check(f"{cadena}: 4 UTXO necesitan QR animado", len(p["qr"]) > 1)
    scanned = via_qr(p["qr"])
    check(f"{cadena}: el decodificador del SeedSigner lee el QR y el PSBT es identico",
          scanned is not None and scanned.serialize() == base64.b64decode(p["psbt"]))
    parser = PSBTParser(scanned, seed=seed, network=SettingsConstants.MAINNET, xbt_mode=xbt_mode)
    check(f"{cadena}: el SeedSigner ve la misma comision que Milky", parser.fee_amount == p["comision"])
    parser.sign()
    firmado = base64.b64encode(PSBTParser.trim(scanned).serialize()).decode()
    r = web.api_revisar({"preparado": p["psbt"], "firmado": firmado, "cadena": cadena})
    check(f"{cadena}: revisar acepta la firma y el txid coincide", r["txid"] == p["txid"] and r["comision"] == p["comision"])
    # solo con el PSBT firmado (recortado por el SeedSigner), sin haber preparado nada en la pagina
    def fake_fill(psbt, c, ref=base64.b64decode(p["psbt"])):
        for i, o in zip(psbt.inputs, PSBT.parse(ref).inputs): i.witness_utxo = o.witness_utxo
    real_fill, web._fill_prevouts = web._fill_prevouts, fake_fill
    r2 = web.api_revisar({"firmado": firmado})
    check(f"{cadena}: solo con el firmado deduce la cadena y da el mismo resultado",
          r2["cadena"] == cadena and r2["txid"] == p["txid"] and r2["comision"] == p["comision"] and r2["destinos"][0]["direccion"] == dest)
    r3 = web.api_revisar({"preparado": web.api_preparar({**req, "utxos": ops[:1]})["psbt"], "firmado": firmado, "cadena": "xbt" if cadena == "spm" else "spm"})
    check(f"{cadena}: un preparado de otro movimiento en pantalla no estorba", r3["cadena"] == cadena and r3["txid"] == p["txid"])
    check(f"{cadena}: solo firmado, sin EMITIR no se emite", fails(web.api_emitir, {"firmado": firmado, "confirmo": ""}))
    check(f"{cadena}: solo con el PSBT sin firmar no pasa", fails(web.api_revisar, {"firmado": p["psbt"]}))
    web._fill_prevouts = real_fill
    otra = "spm" if cadena == "xbt" else "xbt"
    check(f"{cadena}: la misma firma no pasa como {otra}", fails(web.api_revisar, {"preparado": p["psbt"], "firmado": firmado, "cadena": otra}))
    check(f"{cadena}: sin escribir EMITIR no se emite", fails(web.api_emitir, {"preparado": p["psbt"], "firmado": firmado, "cadena": cadena, "confirmo": "si"}))
    check(f"{cadena}: sin firmar no pasa", fails(web.api_revisar, {"preparado": p["psbt"], "firmado": p["psbt"], "cadena": cadena}))
    check(f"{cadena}: aviso de replay solo en Spamcoin", any("dos cadenas" in a for a in p["avisos"]) == (cadena == "spm"))

p1 = web.api_preparar({"xpub": xpub, "huella": fp, "destino": dest, "fee": 1, "cadena": "xbt", "utxos": ops[:1]})
check("1 UTXO: QR legible por el SeedSigner", via_qr(p1["qr"]).serialize() == base64.b64decode(p1["psbt"]))
base = {"xpub": xpub, "huella": fp, "destino": dest, "fee": 1, "cadena": "xbt", "utxos": ops[:1]}
check("UTXO que solo existe en Spamcoin no se prepara para XBT", fails(web.api_preparar, {**base, "utxos": [ops[4]]}))
check("UTXO ajeno rechazado", fails(web.api_preparar, {**base, "utxos": ["ff" * 32 + ":0"]}))
check("destino invalido rechazado", fails(web.api_preparar, {**base, "destino": "bc1qnope"}))
check("huella invalida rechazada", fails(web.api_preparar, {**base, "huella": "zz"}))
check("comision que se come el importe rechazada", fails(web.api_preparar, {**base, "fee": 100000}))
print(f"\n{sum(ok)}/{len(ok)} comprobaciones pasan"); sys.exit(0 if all(ok) else 1)
