from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import base64

def get_aes_key_size(choice: str) -> int:
    """
    Maps user choice to AES key size in bits.
    
    Args:
        choice (str): '128', '192', or '256'.
    
    Returns:
        int: Key size in bits.
    """
    size_map = {'128': 128, '192': 192, '256': 256}
    return size_map.get(choice.upper(), 128)  # Default to 128

def encrypt_aes(plaintext: str, key: bytes) -> str:
    """
    Encrypts plaintext using AES-CBC with the provided key length.
    
    Args:
        plaintext (str): The message to encrypt.
        key (bytes): Key bytes (16/24/32 for AES-128/192/256).
    
    Returns:
        str: Base64-encoded ciphertext (includes IV prefixed).
    """
    # Generate a random 16-byte IV
    iv = get_random_bytes(AES.block_size)
    
    # Pad the plaintext to multiple of block size
    padded_plaintext = pad(plaintext.encode('utf-8'), AES.block_size)
    
    # Create cipher object (auto-detects variant from key length)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    
    # Encrypt
    ciphertext = cipher.encrypt(padded_plaintext)
    
    # Prefix IV to ciphertext and base64 encode
    encrypted_data = base64.b64encode(iv + ciphertext).decode('utf-8')
    
    return encrypted_data

def decrypt_aes(encrypted_data: str, key: bytes) -> str:
    """
    Decrypts base64-encoded ciphertext using AES-CBC with the provided key.
    
    Args:
        encrypted_data (str): Base64-encoded string (IV + ciphertext).
        key (bytes): Key bytes (16/24/32 for AES-128/192/256).
    
    Returns:
        str: Decrypted plaintext.
    """
    # Decode base64
    raw_data = base64.b64decode(encrypted_data)
    
    # Extract IV (first 16 bytes) and ciphertext
    iv = raw_data[:AES.block_size]
    ciphertext = raw_data[AES.block_size:]
    
    # Create cipher object (auto-detects variant from key length)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    
    # Decrypt and unpad
    padded_plaintext = cipher.decrypt(ciphertext)
    plaintext = unpad(padded_plaintext, AES.block_size).decode('utf-8')
    
    return plaintext

# Main execution
if __name__ == "__main__":
    print("AES Encryption/Decryption Demo")
    print("Available variants: 128-bit (10 rounds), 192-bit (12 rounds), 256-bit (14 rounds)")
    print("-" * 50)
    
    # Prompt for AES variant
    choice = input("Enter AES variant (128/192/256, default 128): ").strip()
    key_bits = get_aes_key_size(choice)
    key_bytes_len = key_bits // 8  # Convert bits to bytes (16/24/32)
    
    # Generate a secure key of appropriate length
    key = get_random_bytes(key_bytes_len)
    print(f"Selected: AES-{key_bits} (key length: {key_bytes_len} bytes)")
    print(f"Generated Key (base64): {base64.b64encode(key).decode('utf-8')}")
    print("-" * 50)
    
    # Take user input for plaintext
    plaintext = input("Enter the plaintext to encrypt: ").strip()
    if not plaintext:
        plaintext = "Default message (empty input provided)"
        print(f"Using default: {plaintext}")
    
    print(f"Original Plaintext: {plaintext}")
    print("-" * 50)
    
    # Encrypt
    ciphertext = encrypt_aes(plaintext, key)
    print(f"Encrypted Ciphertext (base64): {ciphertext}")
    print("-" * 50)
    
    # Decrypt
    decrypted = decrypt_aes(ciphertext, key)
    print(f"Decrypted Plaintext: {decrypted}")
    print("-" * 50)
    
    # Verify
    if plaintext == decrypted:
        print(f"Verification: SUCCESS - Decryption matches original plaintext (AES-{key_bits}).")
    else:
        print("Verification: FAILED - Decryption does not match.")