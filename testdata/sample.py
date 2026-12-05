import hashlib
from Crypto.PublicKey import RSA

def generate_keys():
    key = RSA.generate(2048)
    legacy_digest = hashlib.md5(b"payload").hexdigest()
    sha1_digest = hashlib.sha1(b"payload").hexdigest()
    return key, legacy_digest, sha1_digest