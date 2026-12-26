#!/usr/bin/env python3
"""Milky Lightning Spamcoin - fase 1 (solo lectura).

Dada una clave publica extendida (xpub/ypub/zpub) de la wallet on-chain de un
nodo Lightning, lista sus UTXO en XBT y en Spamcoin (BTC SHA-256) consultando
los servidores Electrum/Fulcrum propios, y los clasifica.

No maneja claves privadas. La xpub solo viaja a los servidores configurados.
"""
import argparse
import hashlib
import json
import socket
import ssl
import sys

from embit import bip32, script
from embit.networks import NETWORKS

FORK_HEIGHT = 961640  # primer bloque propio de XBT

def _load_servers():
    """Servidores Electrum/Fulcrum propios: `servers.json` junto a este fichero
    ({"xbt": ["host", puerto, tls], "spm": [...]}) o variables MILKY_XBT / MILKY_SPM
    con la forma host:puerto[:ssl]."""
    import os
    out = {}
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "servers.json")
    if os.path.exists(path):
        with open(path) as f:
            for k, v in json.load(f).items():
                out[k] = (str(v[0]), int(v[1]), bool(v[2]) if len(v) > 2 else False)
    for k in ("xbt", "spm"):
        env = os.environ.get("MILKY_" + k.upper())
        if env:
            parts = env.rsplit(":", 2) if env.endswith((":ssl", ":tcp")) else env.rsplit(":", 1) + ["tcp"]
            out[k] = (parts[0], int(parts[1]), parts[2] == "ssl")
    return out


class _Servers(dict):
    def __missing__(self, k):
        raise SystemExit(f"falta el servidor '{k}': crea servers.json (ver servers.example.json) "
                         f"o define MILKY_{k.upper()}=host:puerto[:ssl]")


SERVERS = _Servers(_load_servers())

# prefijos SLIP-132 -> tipo de script
VERSIONS = {
    bytes.fromhex("0488b21e"): None,       # xpub (tipo no indicado)
    bytes.fromhex("049d7cb2"): "sh-wpkh",  # ypub
    bytes.fromhex("04b24746"): "wpkh",     # zpub
}
TYPES = ("wpkh", "tr", "sh-wpkh", "pkh")


class Electrum:
    def __init__(self, host, port, tls, timeout=30):
        s = socket.create_connection((host, port), timeout=timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # servidor propio, certificado autofirmado
            s = ctx.wrap_socket(s)
        self.f = s.makefile("rwb")
        self.n = 0
        self.call("server.version", ["milky", "1.4"])

    def batch(self, calls):
        if not calls:
            return []
        ids = []
        out = []
        for method, params in calls:
            self.n += 1
            ids.append(self.n)
            out.append({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params})
        self.f.write((json.dumps(out) + "\n").encode())
        self.f.flush()
        got = {}
        while len(got) < len(ids):
            line = self.f.readline()
            if not line:
                raise RuntimeError("el servidor cerro la conexion")
            msg = json.loads(line)
            for r in msg if isinstance(msg, list) else [msg]:
                if "id" not in r or r["id"] is None:
                    continue
                if r.get("error"):
                    raise RuntimeError(f"error del servidor: {r['error']}")
                got[r["id"]] = r["result"]
        return [got[i] for i in ids]

    def call(self, method, params):
        return self.batch([(method, params)])[0]


def scripthash(spk: bytes) -> str:
    return hashlib.sha256(spk).digest()[::-1].hex()


def parse_key(s):
    """Devuelve (HDKey con version xpub, tipo o None)."""
    from embit import base58
    raw = base58.decode_check(s)
    ver = raw[:4]
    if ver not in VERSIONS:
        raise SystemExit(f"prefijo de clave no reconocido: {s[:4]} (solo xpub/ypub/zpub de mainnet)")
    key = bip32.HDKey.parse(bytes.fromhex("0488b21e") + raw[4:])
    if key.is_private:
        raise SystemExit("eso es una clave PRIVADA; aqui solo se aceptan claves publicas")
    return key, VERSIONS[ver]


def make_script(pub, typ):
    if typ == "wpkh":
        return script.p2wpkh(pub)
    if typ == "tr":
        return script.p2tr(pub)
    if typ == "sh-wpkh":
        return script.p2sh(script.p2wpkh(pub))
    if typ == "pkh":
        return script.p2pkh(pub)
    raise ValueError(typ)


def scan_chain(cli, key, typ, gap):
    """Recorre ramas 0 (recepcion) y 1 (cambio) hasta `gap` direcciones vacias seguidas."""
    found = []  # (branch, index, address, spk_hex, history, unspent)
    for branch in (0, 1):
        bkey = key.derive([branch])
        idx = 0
        empty = 0
        while empty < gap:
            batch = []
            for i in range(idx, idx + gap):
                spk = make_script(bkey.derive([i]).key, typ)
                batch.append((i, spk))
            hist = cli.batch([("blockchain.scripthash.get_history", [scripthash(s.data)]) for _, s in batch])
            used = [(i, s) for (i, s), h in zip(batch, hist) if h]
            unsp = cli.batch([("blockchain.scripthash.listunspent", [scripthash(s.data)]) for _, s in used])
            bals = cli.batch([("blockchain.scripthash.get_balance", [scripthash(s.data)]) for _, s in used])
            for (i, s), u, b in zip(used, unsp, bals):
                # algunos servidores devuelven lista vacia si la direccion tiene demasiados UTXO
                if sum(x["value"] for x in u) != b["confirmed"] + b["unconfirmed"]:
                    raise SystemExit(f"listado incompleto en {s.address(NETWORKS['main'])}: "
                                     "el saldo no cuadra con los UTXO devueltos; no me fio del resultado")
            hmap = {i: h for (i, _), h in zip(batch, hist)}
            for (i, s), u in zip(used, unsp):
                found.append((branch, i, s.address(NETWORKS["main"]), hmap[i], u))
            for (i, _), h in zip(batch, hist):
                empty = 0 if h else empty + 1
                if empty >= gap:
                    break
            idx += gap
    return found


def classify(in_xbt, in_spm, height):
    pre = 0 < height < FORK_HEIGHT
    if in_xbt and in_spm:
        return "AMBAS", "existe en las dos cadenas; movible en XBT con firma nueva (0x20) sin tocar Spamcoin"
    if in_xbt and pre:
        return "SOLO-XBT (gastado en Spamcoin)", "sigue sin gastar en XBT aunque en Spamcoin ya se gasto. Si aquel gasto es valido en XBT cualquiera puede replicarlo; si no lo es (mezcla entradas posteriores al fork, o incumple reglas de XBT) se queda aqui. En ambos casos: movible con 0x21, mejor cuanto antes"
    if in_xbt:
        return "SOLO-XBT (nuevo)", "confirmado en XBT tras el fork: recibido alli, o un gasto de Spamcoin replicado en XBT cuyo resultado sigue sin gastar aqui; movible con firma 0x21"
    if pre:
        return "SOLO-SPAMCOIN (gastado en XBT)", "el XBT de este UTXO ya se movio"
    return "SOLO-SPAMCOIN (nuevo)", "recibido en Spamcoin tras el fork (o sin confirmar); no hay XBT aqui"


def collect(key, types, gap=30):
    """Devuelve (alturas, filas de UTXO clasificados, n. de direcciones con historial)."""
    clis = {name: Electrum(*srv) for name, srv in SERVERS.items()}
    tips = {n: c.call("blockchain.headers.subscribe", [])["height"] for n, c in clis.items()}

    rows = []
    used_addrs = 0
    for typ in types:
        res = {n: scan_chain(c, key, typ, gap) for n, c in clis.items()}
        addrs = {}
        for chain, found in res.items():
            for branch, i, addr, hist, unsp in found:
                e = addrs.setdefault((branch, i), {"addr": addr, "xbt": {}, "spm": {}})
                for u in unsp:
                    e[chain][(u["tx_hash"], u["tx_pos"])] = u
        used_addrs += len(addrs)
        for (branch, i), e in sorted(addrs.items()):
            for op in sorted(set(e["xbt"]) | set(e["spm"])):
                u = e["xbt"].get(op) or e["spm"].get(op)
                cls, note = classify(op in e["xbt"], op in e["spm"], u["height"])
                rows.append({"tipo": typ, "ruta": f"{branch}/{i}", "direccion": e["addr"],
                             "txid": op[0], "vout": op[1], "sats": u["value"],
                             "altura": u["height"], "clase": cls, "nota": note})

    return tips, rows, used_addrs


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("key", help="xpub/ypub/zpub de la cuenta (p. ej. m/84'/0'/0')")
    ap.add_argument("--type", choices=TYPES, action="append",
                    help="tipo de direccion; repetible. Por defecto: el del prefijo, o wpkh+tr si es xpub")
    ap.add_argument("--gap", type=int, default=100, help="direcciones vacias seguidas antes de parar (100)")
    ap.add_argument("--json", action="store_true", help="salida JSON")
    a = ap.parse_args()

    key, hinted = parse_key(a.key)
    types = a.type or ([hinted] if hinted else ["wpkh", "tr"])

    tips, rows, used_addrs = collect(key, types, a.gap)

    if a.json:
        json.dump({"tips": tips, "fork": FORK_HEIGHT, "utxos": rows}, sys.stdout, indent=1)
        print()
        return

    print(f"XBT altura {tips['xbt']} | Spamcoin altura {tips['spm']} | fork {FORK_HEIGHT}")
    print(f"tipos: {', '.join(types)} | direcciones con historial: {used_addrs} | UTXO: {len(rows)}\n")
    totals = {}
    for r in rows:
        totals[r["clase"]] = totals.get(r["clase"], 0) + r["sats"]
        print(f"[{r['clase']}] {r['sats']/1e8:.8f}  {r['tipo']} {r['ruta']}  {r['direccion']}")
        print(f"    {r['txid']}:{r['vout']}  altura {r['altura']}")
    print()
    for cls, sats in sorted(totals.items()):
        print(f"{cls:34s} {sats/1e8:.8f}")
    print("\nNota: los fondos en canales Lightning abiertos NO aparecen aqui (no cuelgan de la xpub).")


if __name__ == "__main__":
    main()
