# RSA
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, utils, padding
from cryptography.exceptions import InvalidSignature
# AES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from os import urandom
# yaml
from yaml import safe_load


config = safe_load(open("config.yaml", "r"))
rsa_config = config["rsa"]
aes_config = config["aes"]
del config

"""

RSA encryption - Asymmetric
"""


def decrypt_rsa(cipher_text: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.decrypt(
        cipher_text,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


# Verify using sender's public key
def verify_rsa(signature: bytes, message: bytes, public_key: rsa.RSAPublicKey) -> bool:
    try:
        public_key.verify(
            signature,
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
    except InvalidSignature:
        return False
    return True


def generate_private_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(
        public_exponent=rsa_config["public-exponent"],
        key_size=rsa_config["key-size"]
    )


def deserialize_public_key(public_key: bytes) -> rsa.RSAPublicKey:
    return serialization.load_pem_public_key(public_key)


def serialize_public_key(public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.public_bytes(
       encoding=serialization.Encoding.PEM,
       format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


"""

AES encryption - Symmetric
"""


def aes_add_padding(plaintext: bytes) -> bytes:
    remainder = aes_config["block-size"] - (len(plaintext) % aes_config["block-size"])
    return plaintext + bytes([remainder] * remainder)


def aes_remove_padding(plaintext: bytes) -> bytes:
    last = plaintext[-1]
    return plaintext[:-last]


def encrypt_aes(plaintext: bytes, key: bytes) -> bytes:
    plaintext = aes_add_padding(plaintext)
    iv = urandom(aes_config["iv-length"])

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    return iv + (encryptor.update(plaintext) + encryptor.finalize())


def decrypt_aes(ciphertext: bytes, key: bytes) -> bytes:
    iv, ciphertext = ciphertext[:aes_config["iv-length"]], ciphertext[aes_config["iv-length"]:]

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    return aes_remove_padding(plaintext)


def generate_aes_key() -> bytes:
    return urandom(aes_config["key-length"])


if __name__ == "__main__":
    pass
