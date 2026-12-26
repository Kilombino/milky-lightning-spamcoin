"""Tests: AEZ against the reference implementation's vectors, aezeed against LND's."""
import json, sys, glob, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import aezeed
from embit.wordlists.bip39 import WORDLIST

def test_aez(vecdir):
    n = skipped = 0
    for f in sorted(glob.glob(vecdir + "/encrypt*.json")):
        for v in json.load(open(f)):
            k, nonce = bytes.fromhex(v["k"]), bytes.fromhex(v["nonce"])
            ad = [bytes.fromhex(x) for x in v["data"]]
            m, c, tau = bytes.fromhex(v["m"]), bytes.fromhex(v["c"]), v["tau"]
            if len(m) + tau >= 32:
                skipped += 1; continue
            assert aezeed.aez_encrypt(k, nonce, ad, tau, m) == c, (f, v)
            if tau:
                assert aezeed.aez_decrypt(k, nonce, ad, tau, c) == m, (f, v)
                bad = bytes([c[0] ^ 1]) + c[1:]
                assert aezeed.aez_decrypt(k, nonce, ad, tau, bad) is None
            n += 1
    return n, skipped

ENT = bytes.fromhex("81b637d86359e6960de795e41e0b4cfd")
# (passphrase, birthday, scrypt N, mnemonic)
V = [
 # lnd/aezeed/cipherseed_test.go version0TestVectors (that test file runs scrypt with N=16)
 (b"", 0, 16, "ability liquid travel stem barely drastic pact cupboard apple thrive morning oak feature tissue couch old math inform success suggest drink motion know royal"),
 (b"!very_safe_55345_password*", 3365, 16, "able tree stool crush transfer cloud cross three profit outside hen citizen plate ride require leg siren drum success suggest drink require fiscal upgrade"),
 # same inputs through lnd's aezeed package with the production N=32768 (generated with the Go code)
 (b"", 0, 32768, "above judge emerge veteran reform crunch system all snap please shoulder vault hurt city quarter cover enlist swear success suggest drink wagon enrich body"),
 (b"!very_safe_55345_password*", 3365, 32768, "absorb century submit father path glove gloom super divert garden ice mirror wisdom grass dice kit ugly castle success suggest drink monster congress flight"),
]

def test_lnd():
    for pw, bday, n, words in V:
        w = words.split()
        assert aezeed.decode(w, WORDLIST, pw, scrypt_n=n) == (ENT, bday, 0)
        assert aezeed.encode(ENT, b"salt1", WORDLIST, pw, bday, scrypt_n=n) == w
        try: aezeed.decode(w, WORDLIST, b"otra", scrypt_n=n); assert False
        except aezeed.AezeedPassphraseError: pass
        w2 = list(w); w2[3] = "zoo"
        try: aezeed.decode(w2, WORDLIST, pw, scrypt_n=n); assert False
        except aezeed.AezeedChecksumError: pass
    # default arguments are the production parameters
    assert aezeed.decode(V[2][3].split(), WORDLIST)[0] == ENT

if __name__ == "__main__":
    print("AEZ vectores (ok, omitidos por >=32 bytes):", test_aez(sys.argv[1]))
    test_lnd(); print("aezeed LND: 4 vectores ok (decode, encode, pass erronea, palabra erronea)")
