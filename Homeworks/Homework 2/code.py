from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

KEY = get_random_bytes(AES.block_size)

plaintext = b"This is a secret message. It is a secret!"
print(f"Original Plaintext: {plaintext.decode('utf-8')}")

print("\nAES in ECB Mode")

cipher_ecb = AES.new(KEY, AES.MODE_ECB)
ciphertext_ecb = cipher_ecb.encrypt(pad(plaintext, AES.block_size))
print(f"Ciphertext (ECB) [Hex]: {ciphertext_ecb.hex()}")

decipher_ecb = AES.new(KEY, AES.MODE_ECB)
decrypted_ecb = unpad(decipher_ecb.decrypt(ciphertext_ecb), AES.block_size)
print(f"Decrypted Plaintext (ECB): {decrypted_ecb.decode('utf-8')}")

print("\nAES in CBC Mode")

iv = get_random_bytes(AES.block_size)
print(f"Initialization Vector (IV) [Hex]: {iv.hex()}")

cipher_cbc = AES.new(KEY, AES.MODE_CBC, iv)
ciphertext_cbc = cipher_cbc.encrypt(pad(plaintext, AES.block_size))
print(f"Ciphertext (CBC) [Hex]: {ciphertext_cbc.hex()}")

decipher_cbc = AES.new(KEY, AES.MODE_CBC, iv)
decrypted_cbc = unpad(decipher_cbc.decrypt(ciphertext_cbc), AES.block_size)
print(f"Decrypted Plaintext (CBC): {decrypted_cbc.decode('utf-8')}")