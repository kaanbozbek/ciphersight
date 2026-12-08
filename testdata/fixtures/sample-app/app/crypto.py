"""Synthetic fixture. hashlib.md5() in this docstring must be ignored."""
import hashlib
from cryptography.hazmat.primitives.asymmetric import ec, rsa

# hashlib.sha1(b"comment only") must be ignored


def login(password):
    return hashlib.sha1(password.encode()).hexdigest()


def etag(body):
    return hashlib.md5(body).hexdigest()  # cache etag


def keys(size):
    k1 = ec.generate_private_key(ec.SECP256R1())
    k2 = ec.generate_private_key(ec.SECP256K1())
    k3 = rsa.generate_private_key(public_exponent=65537, key_size=size)
    return k1, k2, k3
