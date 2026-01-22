#!/usr/bin/env python3
import hashlib, hmac, json, subprocess
from secp256k1 import PrivateKey, PublicKey
from decimal import Decimal

WALLET_NAME = "wallet_410"
XPRV = "tprv8ZgxMBicQKsPdRbGcxibGR8UKDv16zhqxDyi1aGfz3Qq3gCEEzdXfgLD4y8AfogWeUcWwwAzWf2EQxVHDtE33gGM924JCn7jJbBtfwMxdEU"

def bcli(*args):
    path = "/home/x0/bitcoin-core-test-the-test-Husteem/bitcoin/build/bin/bitcoin-cli"
    # Added -signet to ensure it hits the right chain
    res = subprocess.run([path, "-signet"] + list(args), capture_output=True, encoding="utf-8")
    return res.stdout.strip()

def base58_decode(s):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = 0
    for char in s: n = n * 58 + alphabet.index(char)
    # Extended keys are 78 bytes + 4 bytes checksum
    return n.to_bytes(82, 'big')[:-4]

def tagged_hash(data, tag):
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()

def derive_child(key, chain, idx, hardened):
    val = (idx | 0x80000000) if hardened else idx
    # BIP32: Hardened uses 0x00 + priv, Normal uses pubkey
    if hardened:
        data = b'\x00' + key.private_key + val.to_bytes(4, 'big')
    else:
        data = key.pubkey.serialize() + val.to_bytes(4, 'big')
    
    I = hmac.new(chain, data, hashlib.sha512).digest()
    IL, IR = I[:32], I[32:]
    # Tweak the private key and return new chaincode
    return PrivateKey(key.tweak_add(IL), raw=True), IR

def get_p2tr(priv):
    # BIP340: Internal key P must have an even Y coordinate
    pub_bytes = priv.pubkey.serialize()
    # If prefix is 03, the Y is odd. We must negate the private key to make Y even.
    if pub_bytes[0] == 0x03:
        SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        secret = (SECP256K1_ORDER - int.from_bytes(priv.private_key, 'big')) % SECP256K1_ORDER
        priv = PrivateKey(secret.to_bytes(32, 'big'), raw=True)
        pub_bytes = priv.pubkey.serialize()
    
    internal_pub_x = pub_bytes[1:33]
    
    # BIP341/386: tweak = tagged_hash("TapTweak", internal_pub_x)
    tweak = tagged_hash(internal_pub_x, "TapTweak")
    
    # Tweaked private key Q = P + tweak
    tweaked_priv = PrivateKey(priv.tweak_add(tweak), raw=True)
    
    # Final Witness Program: 5120 + 32-byte X-only pubkey
    return "5120" + tweaked_priv.pubkey.serialize()[1:33].hex()

if __name__ == "__main__":
    # Decode and setup master key
    raw = base58_decode(XPRV)
    # Master key is at 46:78, Chaincode at 13:45
    k, c = PrivateKey(raw[46:78], raw=True), raw[13:45]
    
    # Derivation Path: m/86h/1h/0h/0 (three hardened, one normal)
    for i, h in [(86, True), (1, True), (0, True), (0, False)]:
        k, c = derive_child(k, c, i, h)
    
    # Derive 2000 targets (Step 3 in README)
    targets = {}
    for i in range(2000):
        child_priv, _ = derive_child(k, c, i, False)
        targets[get_p2tr(child_priv)] = i

    balance = Decimal('0')
    utxos = {} # To track spent coins

    # Scan first 300 blocks
    block_count = int(bcli("getblockcount"))
    limit = min(block_count, 300)
    
    for height in range(limit + 1):
        block_hash = bcli("getblockhash", str(height))
        block = json.loads(bcli("getblock", block_hash, "2"), parse_float=Decimal)
        
        for tx in block['tx']:
            txid = tx['txid']
            # 1. Check Inputs (Coins Spent)
            for vin in tx['vin']:
                if "txid" in vin:
                    outpoint = f"{vin['txid']}:{vin['vout']}"
                    if outpoint in utxos:
                        balance -= utxos[outpoint]
                        del utxos[outpoint]
            
            # 2. Check Outputs (Coins Received)
            for vout in tx['vout']:
                script = vout['scriptPubKey'].get('hex')
                if script in targets:
                    value = vout['value']
                    balance += value
                    utxos[f"{txid}:{vout['n']}"] = value

    # Final output format required by README
    print(f"{WALLET_NAME} {balance:.8f}")