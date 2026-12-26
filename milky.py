#!/usr/bin/env python3
"""Milky Lightning Spamcoin - preparar y emitir un movimiento solo-XBT.

  milky.py preparar --xpub XPUB --huella 1a2b3c4d --tipo wpkh \\
        --utxo TXID:VOUT [--utxo ...] --destino bc1... --fee 0.5 -o mover.psbt
  milky.py emitir mover.psbt firmado.psbt

`preparar` no usa claves privadas. El PSBT se firma fuera (SeedSigner, "LND Spamcoin
rescue"). Por defecto todo es para XBT (firmas 0x21, servidor de XBT). Con
--cadena spm prepara y emite en Spamcoin con firmas corrientes (modo XBT apagado
en el SeedSigner).
"""
import argparse
import base64
import sys

from embit.psbt import PSBT

import scan
import txbuild

PURPOSE = {"wpkh": "84h", "tr": "86h"}
NOMBRE = {"xbt": "XBT", "spm": "Spamcoin"}


def read_psbt(path) -> PSBT:
    raw = open(path, "rb").read().strip()
    return PSBT.parse(raw if raw[:5] == b"psbt\xff" else base64.b64decode(raw))


def preparar(a):
    key, hinted = scan.parse_key(a.xpub)
    typ = a.tipo or hinted or "wpkh"
    if typ not in PURPOSE:
        raise SystemExit("solo wpkh (bc1q) o tr (bc1p)")
    fp = bytes.fromhex(a.huella)
    if len(fp) != 4:
        raise SystemExit("la huella (master fingerprint) son 8 caracteres hex")
    tips, rows, _ = scan.collect(key, [typ], a.gap)
    by_op = {f"{r['txid']}:{r['vout']}": r for r in rows}
    chosen = []
    replay = False
    for op in a.utxo:
        r = by_op.get(op)
        if r is None:
            raise SystemExit(f"{op}: no es un UTXO de esta xpub ({typ})")
        need = ("AMBAS", "SOLO-XBT") if a.cadena == "xbt" else ("AMBAS", "SOLO-SPAMCOIN")
        if not r["clase"].startswith(need):
            raise SystemExit(f"{op}: no existe en {NOMBRE[a.cadena]} ({r['clase']})")
        if a.cadena == "spm" and r["clase"].startswith("AMBAS"):
            replay = True
        if r["altura"] <= 0:
            raise SystemExit(f"{op}: sin confirmar")
        print(f"  {r['sats']/1e8:.8f}  {r['direccion']}  [{r['clase']}]")
        chosen.append(r)
    path = a.ruta or f"m/{PURPOSE[typ]}/0h/0h"
    psbt = txbuild.build_sweep(key, fp, path, chosen, a.destino, a.fee, unified=a.cadena == "xbt")
    total = sum(r["sats"] for r in chosen)
    out = psbt.tx.vout[0].value
    print(f"entradas {total/1e8:.8f}  ->  {a.destino}  {out/1e8:.8f}   comision {total-out} sat ({a.fee} sat/vB)")
    if a.fee < 1:
        print("aviso: por debajo de 1 sat/vB solo la propagan y minan nodos que lo permitan")
    open(a.o, "w").write(base64.b64encode(psbt.serialize()).decode() + "\n")
    if replay:
        print("AVISO: hay UTXO que tambien existen en XBT. Esta firma vale en las dos cadenas:\n"
              "       cualquiera podra repetirla en XBT y el XBT ira a la misma direccion de destino.\n"
              "       Mueve antes el XBT (--cadena xbt) o asegurate de controlar el destino en ambas.")
    modo = "ACTIVADO" if a.cadena == "xbt" else "APAGADO"
    print(f"PSBT sin firmar en {a.o} (ruta de cuenta {path}) para {NOMBRE[a.cadena]}.")
    print(f"Firmalo con el SeedSigner con el modo XBT {modo}.")


def emitir(a):
    unsigned, signed = read_psbt(a.preparado), read_psbt(a.firmado)
    tx = txbuild.finalize(signed, unsigned, unified=a.cadena == "xbt")
    total = sum(i.witness_utxo.value for i in unsigned.inputs)
    out = sum(o.value for o in tx.vout)
    print(f"txid {tx.txid().hex()}")
    print(f"{len(tx.vin)} entradas, {total/1e8:.8f} -> {out/1e8:.8f}, comision {total-out} sat")
    if a.cadena == "xbt":
        print("firmas 0x21: valida en XBT, invalida en la cadena SHA-256")
    else:
        print("firmas corrientes: valida en Spamcoin; si los UTXO son anteriores al fork, tambien en XBT")
    if not a.si and input(f"Escribe EMITIR para enviarla a la red {NOMBRE[a.cadena]}: ").strip() != "EMITIR":
        raise SystemExit("cancelado")
    cli = scan.Electrum(*scan.SERVERS[a.cadena])
    print("emitida:", cli.call("blockchain.transaction.broadcast", [tx.serialize().hex()]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("preparar")
    p.add_argument("--xpub", required=True)
    p.add_argument("--huella", required=True, help="master fingerprint (8 hex), la que muestra el SeedSigner o lncli")
    p.add_argument("--tipo", choices=list(PURPOSE))
    p.add_argument("--ruta", help="ruta de la cuenta si no es la estandar m/84h/0h/0h o m/86h/0h/0h")
    p.add_argument("--utxo", action="append", required=True, metavar="TXID:VOUT")
    p.add_argument("--destino", required=True)
    p.add_argument("--fee", type=float, required=True, help="sat/vB, admite decimales")
    p.add_argument("--gap", type=int, default=30)
    p.add_argument("--cadena", choices=["xbt", "spm"], default="xbt", help="xbt (por defecto) o spm = Spamcoin")
    p.add_argument("-o", default="mover.psbt")
    p.set_defaults(f=preparar)
    p = sub.add_parser("emitir")
    p.add_argument("preparado")
    p.add_argument("firmado")
    p.add_argument("--si", action="store_true", help="no pedir confirmacion")
    p.add_argument("--cadena", choices=["xbt", "spm"], default="xbt")
    p.set_defaults(f=emitir)
    a = ap.parse_args()
    try:
        a.f(a)
    except txbuild.BuildError as e:
        raise SystemExit(f"error: {e}")


if __name__ == "__main__":
    main()
