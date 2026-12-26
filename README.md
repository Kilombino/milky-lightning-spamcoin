# Milky Lightning Spamcoin

Separate the **XBT** (Bitcoin, BLAKE2b) that an **LND** node on the SHA-256 chain ("Spamcoin") still holds on-chain, **without closing channels and without typing the node's seed into a computer**.

Milky never sees a private key. It reads public data from your own Electrum/Fulcrum servers (one per chain), builds a PSBT, and you sign it on an air-gapped [SeedSigner BTC (XBT)](https://github.com/Kilombino/seedsigner/tree/xbt) with its *LND Spamcoin rescue* option, which loads LND's 24-word aezeed. The interface is in Spanish.

Experimental software. Try it with a small UTXO first.

## What it does

1. **UTXO scan.** Give it the account xpub of the node's on-chain wallet (`lncli wallet accounts list`: `m/84'/0'/0'` for bc1q, `m/86'/0'/0'` for bc1p). It lists the UTXOs on both chains and classifies them: on both chains, only on XBT (spent on Spamcoin, or new), only on Spamcoin (spent on XBT, or new). Channel funds are 2-of-2 outputs that do not hang from the xpub, so nothing listed here closes a channel.
2. **Channels.** Paste the output of `lncli listchannels` (and `closedchannels`). For each channel it looks at the funding output on both chains: XBT at stake (output alive on XBT), Spamcoin only, closed on both (same close replayed, or a different one), or **alert**: spent on XBT while the channel is still open on Spamcoin. No keys involved.
3. **Coin control and PSBT.** Tick UTXOs, give a destination and a fee rate (decimals allowed, e.g. 0.2 sat/vB) and it builds a sweep PSBT, shown as an animated QR for the SeedSigner or as a file.
   * *Move on XBT*: signatures must carry the unified sighash `0x21`, valid only on XBT. Sign with **XBT mode on**.
   * *Move on Spamcoin*: ordinary signatures. Sign with **XBT mode off**. If the coins also exist on XBT, anyone can replay the transaction there; Milky warns about it.
4. **Broadcast.** Upload or paste a signed PSBT. It does not have to be one prepared in the page: the chain is deduced from the signatures (`0x21` → XBT, ordinary → Spamcoin), the spent outputs are read from the chain, and it shows destinations and fee. A signature made for one chain is never broadcast to the other. You have to type `EMITIR`.

## Install

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp servers.example.json servers.json   # your own Fulcrum/Electrum servers: [host, port, tls]
.venv/bin/python web.py                # http://127.0.0.1:12702
```

The page listens on localhost only, keeps nothing on disk and logs nothing (requests carry the xpub, which reveals every address of the wallet). Reach it from another machine with `ssh -L 12702:127.0.0.1:12702 user@host`. `milky.service.example` is a hardened systemd unit.

Use your **own** servers: whoever runs the server learns your addresses. `MILKY_XBT` / `MILKY_SPM` (`host:port[:ssl]`) override `servers.json`.

Command line: `scan.py XPUB`, `channels.py listchannels.json`, `milky.py preparar … / emitir …`.

## Things to know

* Fees under 1 sat/vB only propagate through nodes that relay them (`minrelaytxfee`).
* The XBT inside a channel cannot be moved by you alone. It comes out when the channel closes. A **cooperative** close pays your side to a wallet address (visible with the xpub) and, being an ordinary signature, can be replayed on XBT. A **force** close pays to a time-locked script that is not under the xpub; LND sweeps it later, and that sweep has to be replayed too.
* LND only watches its own chain. On a channel that also exists on XBT, the peer could broadcast an old state on XBT and the node would not react. The channel check is there to notice.
* XBT fork height: 961640. After it both signature forms are valid on XBT; `0x21` is valid only there.

## Files

| | |
|-|-|
| `scan.py` | xpub scanner, both chains |
| `channels.py` | channel funding outputs on both chains |
| `txbuild.py` | PSBT building, finalizing and signature-type checks |
| `web.py`, `web.html` | local web interface |
| `milky.py` | command line |
| `aezeed.py` | pure-Python LND aezeed decoder (AEZ + scrypt), same code as in the SeedSigner fork; not used by the web page |
| `tests/` | aezeed vectors, offline web cycle (needs the SeedSigner fork installed), regtest end-to-end with two nodes |

## License

MIT
