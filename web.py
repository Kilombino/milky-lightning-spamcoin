#!/usr/bin/env python3
"""Milky Lightning Spamcoin - interfaz web local (sin claves privadas).

Escucha solo en 127.0.0.1. Se entra por tunel SSH:
    ssh -L 12702:127.0.0.1:12702 usuario@maquina   ->   http://127.0.0.1:12702
No guarda nada en disco: la xpub vive en la pestana del navegador.
"""
import base64
import io
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import qrcode
from embit.psbt import PSBT

import channels
import scan
import txbuild

HOST, PORT = "127.0.0.1", 12702
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
PURPOSE = {"wpkh": "84h", "tr": "86h"}
NOMBRE = {"xbt": "XBT", "spm": "Spamcoin"}
CLASES = {"xbt": ("AMBAS", "SOLO-XBT"), "spm": ("AMBAS", "SOLO-SPAMCOIN")}
QR_CHUNK = 220


class Fallo(Exception):
    pass


def parse_psbt(b64: str) -> PSBT:
    try:
        raw = base64.b64decode(b64.strip(), validate=True)
        return PSBT.parse(raw)
    except Exception:
        raise Fallo("eso no es un PSBT valido")


def qr_frames(psbt_b64: str):
    """PSBT en base64 troceado al estilo Specter ("p1of3 ..."), que SeedSigner lee."""
    parts = [psbt_b64[i:i + QR_CHUNK] for i in range(0, len(psbt_b64), QR_CHUNK)]
    texts = parts if len(parts) == 1 else [f"p{i+1}of{len(parts)} {p}" for i, p in enumerate(parts)]
    out = []
    for t in texts:
        q = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, box_size=6, border=3)
        q.add_data(t)
        q.make(fit=True)
        buf = io.BytesIO()
        q.make_image().save(buf, format="PNG")
        out.append("data:image/png;base64," + base64.b64encode(buf.getvalue()).decode())
    return out


def api_scan(d):
    key, hinted = scan.parse_key(d["xpub"].strip())
    types = [d["tipo"]] if d.get("tipo") in PURPOSE else ([hinted] if hinted in PURPOSE else ["wpkh", "tr"])
    tips, rows, used = scan.collect(key, types, int(d.get("gap") or 30))
    return {"alturas": tips, "fork": scan.FORK_HEIGHT, "direcciones": used, "utxos": rows}


def api_canales(d):
    texto = d.get("texto") or ""
    if len(texto) > 2_000_000:
        raise ValueError("texto demasiado largo")
    try:
        return channels.check(channels.parse_input(texto))
    except channels.ChannelError as e:
        raise ValueError(str(e))


def api_preparar(d):
    cadena = d["cadena"]
    if cadena not in NOMBRE:
        raise Fallo("cadena desconocida")
    key, _ = scan.parse_key(d["xpub"].strip())
    try:
        fp = bytes.fromhex(d["huella"].strip())
    except ValueError:
        fp = b""
    if len(fp) != 4:
        raise Fallo("la huella (master fingerprint) son 8 caracteres hexadecimales")
    try:
        fee = float(str(d["fee"]).replace(",", "."))
    except ValueError:
        raise Fallo("comision no valida")
    wanted = set(d["utxos"])
    if not wanted:
        raise Fallo("no has marcado ningun UTXO")
    # se vuelve a consultar: no se confia en lo que mande el navegador
    tips, rows, _ = scan.collect(key, list(PURPOSE), int(d.get("gap") or 30))
    by_op = {f"{r['txid']}:{r['vout']}": r for r in rows}
    chosen, replay = [], False
    for op in sorted(wanted):
        r = by_op.get(op)
        if r is None:
            raise Fallo(f"{op}: ya no es un UTXO de esta xpub")
        if not r["clase"].startswith(CLASES[cadena]):
            raise Fallo(f"{op}: no existe en {NOMBRE[cadena]}")
        if r["altura"] <= 0:
            raise Fallo(f"{op}: sin confirmar")
        replay |= cadena == "spm" and r["clase"].startswith("AMBAS")
        chosen.append(r)
    tipos = {r["tipo"] for r in chosen}
    if len(tipos) != 1:
        raise Fallo("mezcla de bc1q y bc1p: haz un movimiento por cada tipo")
    typ = tipos.pop()
    path = (d.get("ruta") or "").strip() or f"m/{PURPOSE[typ]}/0h/0h"
    try:
        psbt = txbuild.build_sweep(key, fp, path, chosen, d["destino"].strip(), fee, unified=cadena == "xbt")
    except txbuild.BuildError as e:
        raise Fallo(str(e))
    except Exception:
        raise Fallo("direccion de destino no valida")
    total = sum(r["sats"] for r in chosen)
    out = psbt.tx.vout[0].value
    b64 = base64.b64encode(psbt.serialize()).decode()
    avisos = []
    if replay:
        avisos.append("Hay UTXO que tambien existen en XBT: esta firma vale en las dos cadenas y cualquiera "
                      "podra repetirla en XBT hacia la misma direccion. Mueve antes el XBT.")
    if fee < 1:
        avisos.append("Por debajo de 1 sat/vB solo la propagan y minan nodos que lo permitan.")
    return {"psbt": b64, "qr": qr_frames(b64), "txid": psbt.tx.txid().hex(), "entradas": total, "salida": out,
            "comision": total - out, "ruta": path, "cadena": cadena, "avisos": avisos,
            "modo_xbt": "ACTIVADO" if cadena == "xbt" else "APAGADO"}


def _final(d):
    signed = parse_psbt(d["firmado"])
    unsigned = parse_psbt(d["preparado"]) if d.get("preparado") else None
    if unsigned is not None and unsigned.tx.txid() != signed.tx.txid():
        unsigned = None  # el preparado en pantalla es de otro movimiento: se revisa el firmado por si solo
    try:
        if unsigned is not None and d.get("cadena") in NOMBRE:
            cadena = d["cadena"]
        else:
            cadena = "xbt" if txbuild.detect_unified(signed) else "spm"
        if unsigned is None:
            _fill_prevouts(signed, cadena)
        tx = txbuild.finalize(signed, unsigned, unified=cadena == "xbt")
    except txbuild.BuildError as e:
        raise Fallo(str(e))
    total = sum(i.witness_utxo.value for i in (unsigned or signed).inputs)
    out = sum(o.value for o in tx.vout)
    if out > total:
        raise Fallo("las salidas suman mas que las entradas")
    aviso = ("Firma corriente: si las entradas existen tambien en la otra cadena, cualquiera puede replicar alli "
             "esta transaccion." if cadena == "spm" else "")
    return cadena, tx, {"aviso": aviso, "txid": tx.txid().hex(), "entradas": total, "salida": out, "comision": total - out,
                        "cadena": cadena, "n": len(tx.vin), "vsize": _vsize(tx),
                        "destinos": [{"direccion": _addr(o.script_pubkey), "sats": o.value} for o in tx.vout]}


def _vsize(tx):
    full = len(tx.serialize())
    w = tx.vin[0].witness.__class__
    stripped = type(tx).parse(tx.serialize())
    for v in stripped.vin:
        v.witness = w([])
    base = len(stripped.serialize())
    return (base * 3 + full + 3) // 4


def _addr(spk):
    try:
        return spk.address(scan.NETWORKS["main"])
    except Exception:
        return "script " + spk.data.hex()


def _fill_prevouts(psbt, cadena):
    """Sin el PSBT preparado: las salidas que se gastan se leen de la cadena."""
    from embit.transaction import Transaction
    falta = [(i, v) for i, v in enumerate(psbt.tx.vin) if psbt.inputs[i].witness_utxo is None]
    if not falta:
        return
    otra = "spm" if cadena == "xbt" else "xbt"
    clis = {}
    for i, vin in falta:
        raw = None
        for n in (cadena, otra):
            try:
                clis[n] = clis.get(n) or scan.Electrum(*scan.SERVERS[n])
                raw = clis[n].call("blockchain.transaction.get", [vin.txid.hex()])
                break
            except (RuntimeError, OSError):
                continue
        if not raw:
            raise Fallo(f"input {i}: no encuentro la transaccion {vin.txid.hex()[:12]}… que gasta")
        prev = Transaction.from_string(raw)
        if prev.txid() != vin.txid or vin.vout >= len(prev.vout):
            raise Fallo(f"input {i}: el servidor devolvio una transaccion que no cuadra")
        psbt.inputs[i].witness_utxo = prev.vout[vin.vout]


def api_revisar(d):
    return _final(d)[2]


def api_emitir(d):
    if d.get("confirmo") != "EMITIR":
        raise Fallo("falta la confirmacion")
    cadena, tx, info = _final(d)
    cli = scan.Electrum(*scan.SERVERS[cadena])
    try:
        info["emitida"] = cli.call("blockchain.transaction.broadcast", [tx.serialize().hex()])
    except RuntimeError as e:
        raise Fallo(f"el servidor de {NOMBRE[cadena]} la rechazo: {e}")
    return info


API = {"/api/scan": api_scan, "/api/canales": api_canales, "/api/preparar": api_preparar, "/api/revisar": api_revisar, "/api/emitir": api_emitir}
PAGE = open(__file__.rsplit("/", 1)[0] + "/web.html", "rb").read() if "/" in __file__ else open("web.html", "rb").read()


class H(BaseHTTPRequestHandler):
    server_version = "Milky"

    def log_message(self, *a):  # sin registro: las peticiones llevan la xpub
        pass

    def _send(self, code, body, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def _host_ok(self):
        return self.headers.get("Host") in ALLOWED_HOSTS

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, b"host no permitido", "text/plain")
        if self.path == "/":
            return self._send(200, PAGE, "text/html; charset=utf-8")
        self._send(404, b"no", "text/plain")

    def do_POST(self):
        fn = API.get(self.path)
        if (not self._host_ok() or fn is None or self.headers.get("X-Milky") != "1"
                or self.headers.get("Content-Type") != "application/json"):
            return self._send(403, b"no permitido", "text/plain")
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 2_000_000:
                raise Fallo("peticion demasiado grande")
            res = fn(json.loads(self.rfile.read(n)))
            self._send(200, json.dumps(res).encode())
        except (Fallo, SystemExit) as e:
            self._send(400, json.dumps({"error": str(e)}).encode())
        except (KeyError, TypeError, ValueError):
            self._send(400, json.dumps({"error": "peticion mal formada"}).encode())
        except Exception as e:
            self._send(500, json.dumps({"error": f"fallo interno o de conexion con el servidor Electrum: {type(e).__name__}"}).encode())


if __name__ == "__main__":
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
