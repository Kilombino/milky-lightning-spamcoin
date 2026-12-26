#!/usr/bin/env python3
"""Milky Lightning Spamcoin - canales (solo lectura).

Dada la salida de `lncli listchannels` y/o `lncli closedchannels` (o lineas
txid:salida), mira en XBT y en Spamcoin que ha sido de la salida de apertura
de cada canal y dice si hay XBT en juego.

No maneja claves. Los puntos de canal solo viajan a los Fulcrum configurados.
"""
import json
import re
import sys

from embit.transaction import Transaction

import scan

POINT = re.compile(r"\b([0-9a-fA-F]{64}):(\d{1,5})\b")
MAX_CHANNELS = 500


class ChannelError(Exception):
    pass


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def parse_input(text):
    """Devuelve lista de canales {txid, vout, ...datos de lncli si los hay}."""
    chans = {}
    dec = json.JSONDecoder()
    pos = 0
    text = text.strip()
    while pos < len(text):  # admite varios JSON pegados uno tras otro
        m = re.compile(r"[\[{]").search(text, pos)
        if not m:
            break
        try:
            obj, end = dec.raw_decode(text, m.start())
        except ValueError:
            pos = m.start() + 1
            continue
        pos = end
        items = obj.get("channels", []) if isinstance(obj, dict) else obj
        if isinstance(obj, dict) and "channel_point" in obj:
            items = [obj]
        for c in items if isinstance(items, list) else []:
            if not isinstance(c, dict):
                continue
            m2 = POINT.search(str(c.get("channel_point", "")))
            if not m2:
                continue
            key = (m2.group(1).lower(), int(m2.group(2)))
            closed = "close_type" in c or "closing_tx_hash" in c
            d = chans.setdefault(key, {})
            d.update({
                "lnd": "cerrado" if closed else "abierto",
                "capacidad": _int(c.get("capacity")),
                "local": _int(c.get("settled_balance") if closed else c.get("local_balance")),
                "remoto": None if closed else _int(c.get("remote_balance")),
                "par": str(c.get("remote_pubkey", ""))[:66],
                "privado": c.get("private"),
                "iniciador": c.get("initiator") if "initiator" in c else c.get("open_initiator"),
                "activo": c.get("active"),
                "cierre_tipo": c.get("close_type"),
                "cierre_txid": c.get("closing_tx_hash"),
            })
    for m in POINT.finditer(text):  # lineas sueltas txid:salida
        chans.setdefault((m.group(1).lower(), int(m.group(2))), {})
    if not chans:
        raise ChannelError("no encuentro ningun canal: pega la salida de `lncli listchannels` "
                           "o lineas txid:salida")
    if len(chans) > MAX_CHANNELS:
        raise ChannelError(f"demasiados canales ({len(chans)}); maximo {MAX_CHANNELS}")
    return [dict(v, txid=k[0], vout=k[1]) for k, v in chans.items()]


def _rawtx(cli, txid):
    try:
        return cli.call("blockchain.transaction.get", [txid])
    except RuntimeError:
        return None


def _state(cli, txid, vout, sh, has_tx):
    """Estado de la salida en una cadena: ausente / vivo / gastado / incierto."""
    hist = cli.call("blockchain.scripthash.get_history", [sh])
    heights = {h["tx_hash"]: h["height"] for h in hist}
    if txid not in heights:
        # si el servidor conoce la tx pero no la lista en el historial, no me fio
        return {"estado": "incierto" if has_tx else "ausente"}
    out = {"altura": heights[txid]}
    unsp = cli.call("blockchain.scripthash.listunspent", [sh])
    if any(u["tx_hash"] == txid and u["tx_pos"] == vout for u in unsp):
        out["estado"] = "vivo"
        return out
    out["estado"] = "gastado"
    others = [t for t in heights if t != txid][:8]
    for t in others:  # buscar la tx que gasta la salida
        raw = _rawtx(cli, t)
        if not raw:
            continue
        tx = Transaction.from_string(raw)
        if any(i.txid.hex() == txid and i.vout == vout for i in tx.vin):
            out["gasto_txid"] = t
            out["gasto_altura"] = heights[t]
            break
    return out


def verdict(c):
    x, s = c["xbt"]["estado"], c["spm"]["estado"]
    lnd = c.get("lnd")
    if "incierto" in (x, s):
        return "INCIERTO", "El servidor no da un historial coherente para esta salida; no me fio."
    if x == "ausente" and s == "ausente":
        return "NO ENCONTRADO", "La apertura no aparece en ninguna de las dos cadenas (¿sin confirmar o txid mal copiado?)."
    if x == "ausente":
        return "SOLO SPAMCOIN", "La apertura no existe en XBT: este canal no tiene XBT."
    if x == "vivo":
        if s == "vivo":
            return "XBT EN JUEGO", ("El canal existe en las dos cadenas y sigue abierto en ambas. Los XBT estan en el "
                                    "2-de-2: no se mueven sin la otra parte. Tu nodo no vigila XBT.")
        if s == "gastado":
            return "XBT EN JUEGO (cerrado en Spamcoin)", (
                "Cerrado en Spamcoin pero la salida sigue viva en XBT. Si el cierre lleva firma corriente "
                "se puede replicar en XBT (cualquiera puede hacerlo).")
        return "XBT EN JUEGO (solo XBT)", "La apertura existe en XBT y no en Spamcoin."
    # gastado en XBT
    same = c["xbt"].get("gasto_txid") and c["xbt"].get("gasto_txid") == c["spm"].get("gasto_txid")
    if s == "vivo":
        if lnd == "cerrado":
            return "GASTADO EN XBT", "Gastado en XBT y vivo en Spamcoin aunque tu nodo lo da por cerrado."
        return "ALERTA: CERRADO EN XBT", (
            "La salida del canal YA se gasto en XBT pero el canal sigue abierto en Spamcoin. Alguien lo cerro "
            "solo en XBT; mira esa transaccion: puede ser un estado antiguo.")
    if same:
        return "CERRADO EN AMBAS (replicado)", "El mismo cierre esta en las dos cadenas; tu parte en XBT sale donde salio en Spamcoin."
    if s == "gastado" and not (c["xbt"].get("gasto_txid") and c["spm"].get("gasto_txid")):
        return "CERRADO EN AMBAS", "Gastado en las dos cadenas; no he podido comparar las transacciones de cierre."
    if s == "gastado":
        return "CERRADO EN AMBAS (distinto)", "Se cerro con transacciones distintas en cada cadena; revisa la de XBT."
    return "GASTADO EN XBT", "Gastado en XBT; no existe en Spamcoin."


def check(chans):
    clis = {n: scan.Electrum(*scan.SERVERS[n]) for n in ("xbt", "spm")}
    tips = {n: c.call("blockchain.headers.subscribe", [])["height"] for n, c in clis.items()}
    rows = []
    for c in chans:
        raws = {n: _rawtx(cli, c["txid"]) for n, cli in clis.items()}
        raw = raws["spm"] or raws["xbt"]
        row = dict(c)
        if not raw:
            row["xbt"] = row["spm"] = {"estado": "ausente"}
        else:
            tx = Transaction.from_string(raw)
            if tx.txid().hex() != c["txid"]:
                raise ChannelError("el servidor devolvio otra transaccion")
            if c["vout"] >= len(tx.vout):
                row["xbt"] = row["spm"] = {"estado": "ausente"}
            else:
                o = tx.vout[c["vout"]]
                row["sats"] = o.value
                sh = scan.scripthash(o.script_pubkey.data)
                for n, cli in clis.items():
                    row[n] = _state(cli, c["txid"], c["vout"], sh, bool(raws[n]))
        h = row["spm"].get("altura") or row["xbt"].get("altura") or 0
        row["prefork"] = 0 < h < scan.FORK_HEIGHT
        row["veredicto"], row["nota"] = verdict(row)
        rows.append(row)
    order = lambda r: (not r["veredicto"].startswith("ALERTA"), not r["veredicto"].startswith("XBT"), -(r.get("sats") or 0))
    rows.sort(key=order)
    en_juego = [r for r in rows if r["xbt"]["estado"] == "vivo"]
    resumen = {
        "canales": len(rows),
        "con_xbt": len(en_juego),
        "xbt_total": sum(r.get("sats") or 0 for r in en_juego),
        "xbt_tuyo": sum(r.get("local") or 0 for r in en_juego if r.get("lnd") == "abierto"),
        "alertas": sum(r["veredicto"].startswith("ALERTA") for r in rows),
    }
    return {"alturas": tips, "fork": scan.FORK_HEIGHT, "resumen": resumen, "canales": rows}


if __name__ == "__main__":
    src = open(sys.argv[1]).read() if len(sys.argv) > 1 else sys.stdin.read()
    try:
        res = check(parse_input(src))
    except ChannelError as e:
        sys.exit(str(e))
    for r in res["canales"]:
        print(f"{r['veredicto']:<36} {(r.get('sats') or 0)/1e8:.8f}  {r['txid']}:{r['vout']}  "
              f"xbt={r['xbt']['estado']} spm={r['spm']['estado']}")
    s = res["resumen"]
    print(f"\n{s['canales']} canales · {s['con_xbt']} con XBT en juego ({s['xbt_total']/1e8:.8f} en total, "
          f"{s['xbt_tuyo']/1e8:.8f} en tu lado segun lncli) · {s['alertas']} alertas")
