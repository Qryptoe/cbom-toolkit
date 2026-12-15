# rsa.generate_private_key is mentioned in a comment.
from cryptography.hazmat.primitives.asymmetric import rsa as unused_rsa
from cryptography.hazmat.primitives.asymmetric import rsa

def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
# RSA alone is a generic reference.
