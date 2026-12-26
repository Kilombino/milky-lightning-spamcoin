"""Milky Lightning Spamcoin - fase 3: construir el PSBT (coin control) y finalizarlo.

Sin claves privadas: construye un PSBT sin firmar a partir de la xpub de cuenta,
para firmarlo fuera (SeedSigner con "LND Spamcoin rescue"), y despues convierte el
PSBT firmado en una transaccion lista para emitir.

Todos los inputs piden sighash 0x21 (SIGHASH_UNIFIED|ALL): valido en XBT, invalido
en la cadena SHA-256.
"""
import math

from embit import bip32, script
from embit.psbt import PSBT, DerivationPath
from embit.script import Witness, address_to_scriptpubkey
from embit.transaction import Transaction, TransactionInput, TransactionOutput

SIGHASH_UNIFIED_ALL = 0x21
DUST = 294

# vbytes por input (con firma de 72 bytes en p2wpkh, 65 en taproot con sighash explicito)
INPUT_VSIZE = {"wpkh": 68.0, "tr": 57.75}


class BuildError(Exception):
    pass


def estimate_vsize(types, out_scripts) -> float:
    v = 10.5  # version, locktime, contadores, marcador segwit
    v += sum(INPUT_VSIZE[t] for t in types)
    v += sum(8 + 1 + len(s.data) for s in out_scripts)
    return v


def build_sweep(account_xpub: bip32.HDKey, fingerprint: bytes, account_path: str, utxos, dest_address: str,
                feerate: float, locktime: int = 0, unified: bool = True) -> PSBT:
    """
    Gasta enteros los UTXO elegidos a una sola direccion (todo menos la comision).

    utxos: lista de dicts {txid, vout, sats, tipo ('wpkh'|'tr'), ruta 'rama/indice'}
    account_path: ruta de la cuenta, p. ej. "m/84h/0h/0h". Todos los UTXO deben ser
                  del mismo tipo que la cuenta.
    feerate: sat/vB, admite decimales y valores por debajo de 1.
    unified: True = para XBT (pide sighash 0x21). False = para la cadena SHA-256
             (firma corriente; si el UTXO es anterior al fork, replicable en XBT).
    """
    if not utxos:
        raise BuildError("no hay UTXO seleccionados")
    if feerate < 0:
        raise BuildError("comision negativa")
    if len({(u["txid"], u["vout"]) for u in utxos}) != len(utxos):
        raise BuildError("UTXO repetido")
    types = {u["tipo"] for u in utxos}
    if len(types) != 1 or types - set(INPUT_VSIZE):
        raise BuildError("todos los UTXO deben ser del mismo tipo (wpkh o tr), el de la cuenta")
    typ = types.pop()
    dest = address_to_scriptpubkey(dest_address)
    total = sum(u["sats"] for u in utxos)
    fee = math.ceil(estimate_vsize([typ] * len(utxos), [dest]) * feerate)
    if total - fee < DUST:
        raise BuildError(f"tras la comision ({fee} sat) quedan {total - fee} sat: por debajo del minimo")

    base = bip32.parse_path(account_path)
    vin = [TransactionInput(bytes.fromhex(u["txid"]), u["vout"], sequence=0xFFFFFFFD) for u in utxos]
    psbt = PSBT(Transaction(version=2, vin=vin, vout=[TransactionOutput(total - fee, dest)], locktime=locktime))
    for u, inp in zip(utxos, psbt.inputs):
        branch, index = (int(x) for x in u["ruta"].split("/"))
        pub = account_xpub.derive([branch, index]).key
        der = DerivationPath(fingerprint, base + [branch, index])
        if typ == "wpkh":
            spk = script.p2wpkh(pub)
            inp.bip32_derivations[pub] = der
        else:
            spk = script.p2tr(pub)
            inp.taproot_internal_key = pub
            inp.taproot_bip32_derivations[pub] = ([], der)
        inp.witness_utxo = TransactionOutput(u["sats"], spk)
        if unified:
            inp.sighash_type = SIGHASH_UNIFIED_ALL
    return psbt


def _sig(inp):
    if inp.final_scriptwitness and inp.final_scriptwitness.items:
        return inp.final_scriptwitness.items[0]
    if getattr(inp, "taproot_key_sig", None):
        return inp.taproot_key_sig
    if inp.partial_sigs and len(inp.partial_sigs) == 1:
        return next(iter(inp.partial_sigs.values()))
    return None


def detect_unified(signed: PSBT) -> bool:
    """True si todas las firmas son 0x21 (solo XBT), False si ninguna lo es."""
    kinds = set()
    for i, inp in enumerate(signed.inputs):
        sig = _sig(inp)
        if not sig:
            raise BuildError(f"input {i}: sin firmar")
        kinds.add(len(sig) != 64 and sig[-1] == SIGHASH_UNIFIED_ALL)
    if len(kinds) != 1:
        raise BuildError("el PSBT mezcla firmas de XBT (0x21) y firmas corrientes; no se emite")
    return kinds.pop()


def finalize(signed: PSBT, unsigned: PSBT = None, unified: bool = True) -> Transaction:
    """
    Devuelve la transaccion final. Con unified=True exige que cada firma lleve el
    byte 0x21 (solo XBT); con unified=False exige que ninguna lo lleve (cadena
    SHA-256). Asi no se emite por error en una cadena una firma hecha para la otra.
    Si se pasa el PSBT sin firmar original, comprueba que la transaccion es la misma
    y recupera de el los datos que el firmante haya recortado.
    """
    if unsigned is not None:
        if signed.tx.txid() != unsigned.tx.txid():
            raise BuildError("el PSBT firmado no corresponde a la transaccion preparada")
    tx = Transaction.parse(signed.tx.serialize())
    for i, inp in enumerate(signed.inputs):
        ref = unsigned.inputs[i] if unsigned is not None else inp
        if inp.final_scriptwitness and inp.final_scriptwitness.items:
            items = list(inp.final_scriptwitness.items)
            sig = items[0]
        elif getattr(inp, "taproot_key_sig", None):
            sig = inp.taproot_key_sig
            items = [sig]
        elif inp.partial_sigs:
            if len(inp.partial_sigs) != 1:
                raise BuildError(f"input {i}: se esperaba una sola firma")
            ((pub, sig),) = inp.partial_sigs.items()
            if script.p2wpkh(pub) != ref.witness_utxo.script_pubkey:
                raise BuildError(f"input {i}: la firma no es de la clave del UTXO")
            items = [sig, pub.sec()]
        else:
            raise BuildError(f"input {i}: sin firmar")
        is_unified = len(sig) != 64 and sig[-1] == SIGHASH_UNIFIED_ALL
        if unified and not is_unified:
            raise BuildError(f"input {i}: la firma no es 0x21 (solo XBT); no se emite")
        if not unified and (is_unified or (len(sig) != 64 and sig[-1] != 0x01)):
            raise BuildError(f"input {i}: la firma no es una firma corriente (SIGHASH_ALL); no se emite en Spamcoin")
        tx.vin[i].witness = Witness(items)
    return tx
