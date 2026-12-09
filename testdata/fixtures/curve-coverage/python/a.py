from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey
import ecdsa
from ecies import encrypt
from gmssl import sm2
from pygost import gost3410
from py_ecc.bls12_381 import G1
from py_ecc.bn128 import G1 as B
k = ec.generate_private_key(ec.SECP192R1())
k = ec.generate_private_key(ec.SECP521R1())
k = ec.generate_private_key(ec.BrainpoolP512R1())
s = key.sign(d, ec.ECDSA(hashes.SHA256()))
x = Ed448PrivateKey.generate()
y = X448PrivateKey.generate()
sk = ecdsa.SigningKey.generate(curve=ecdsa.SECP256k1)
