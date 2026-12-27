import random
from hash import sha256


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if b == 0:
        return a, 1, 0 
    g, x1, y1 = _egcd(b, a % b) 
    return g, y1, x1 - (a // b) * y1 


def _modinv(a: int, m: int) -> int: 
    g, x, _ = _egcd(a % m, m) 
    if g != 1: 
        raise ValueError("No modular inverse") 
    return x % m 


def _modpow(base: int, exp: int, mod: int) -> int: 
    result = 1 
    b = base % mod 
    e = exp 
    while e > 0: 
        if e & 1: 
            result = (result * b) % mod 
        b = (b * b) % mod 
        e >>= 1 
    return result 


def _is_prime_mr(n: int, rounds: int = 12) -> bool: 
    if n < 2: 
        return False 
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37): 
        if n == p: 
            return True 
        if n % p == 0: 
            return False 
    d = n - 1 
    r = 0 
    while d % 2 == 0: 
        d //= 2 
        r += 1 
    rng = random.SystemRandom() 
    for _ in range(rounds): 
        a = rng.randrange(2, n - 1) 
        x = _modpow(a, d, n) 
        if x == 1 or x == n - 1: 
            continue 
        for _ in range(r - 1): 
            x = _modpow(x, 2, n) 
            if x == n - 1: 
                break 
        else: 
            return False 
    return True 


def _gen_prime(bits: int) -> int: 
    rng = random.SystemRandom() 
    while True: 
        cand = rng.getrandbits(bits) | (1 << (bits - 1)) | 1 
        if _is_prime_mr(cand): 
            return cand 


def generate_keys(bits: int = 512) -> tuple[tuple[int, int], tuple[int, int]]: 
    half = max(256, bits // 2) 
    e = 65537 
    while True: 
        p = _gen_prime(half) 
        q = _gen_prime(half) 
        if p == q: 
            continue 
        n = p * q 
        phi = (p - 1) * (q - 1) 
        g, _, _ = _egcd(e, phi) 
        if g == 1: 
            d = _modinv(e, phi) 
            return (e, n), (d, n) 


def encrypt_int(message: int, public_key: tuple[int, int]) -> int: 
    e, n = public_key 
    if not (0 <= message < n): 
        raise ValueError("Message out of range for modulus n") 
    return _modpow(message, e, n) 


def decrypt_int(ciphertext: int, private_key: tuple[int, int]) -> int: 
    d, n = private_key 
    return _modpow(ciphertext, d, n) 


def encrypt_text(message: str, public_key: tuple[int, int]) -> list[int]: 
    _, n = public_key 
    raw = message.encode("utf-8") 
    block_size = max(1, (n.bit_length() - 1) // 8) 
    out: list[int] = [] 
    for i in range(0, len(raw), block_size): 
        chunk = int.from_bytes(raw[i : i + block_size], "big") 
        out.append(encrypt_int(chunk, public_key)) 
    return out 


def decrypt_text(cipher_blocks: list[int], private_key: tuple[int, int]) -> str: 
    _, n = private_key 
    parts = bytearray() 
    for c in cipher_blocks: 
        m = decrypt_int(c, private_key) 
        size = max(1, (m.bit_length() + 7) // 8) 
        parts.extend(m.to_bytes(size, "big")) 
    return parts.decode("utf-8", errors="replace") 


def sign_message(message: str, private_key: tuple[int, int]) -> int: 
    d, n = private_key 
    h = int(sha256(message.encode("utf-8")), 16) % n 
    return _modpow(h, d, n) 


def verify_signature(message: str, signature: int, public_key: tuple[int, int]) -> bool: 
    e, n = public_key 
    h = int(sha256(message.encode("utf-8")), 16) % n 
    return _modpow(signature, e, n) == h 


def pub_to_str(pub: tuple[int, int]) -> str: 
    return f"{pub[0]}:{pub[1]}" 


def str_to_pub(addr: str) -> tuple[int, int]: 
    e_s, n_s = addr.split(":", 1) 
    return int(e_s), int(n_s) 


def short_addr(addr: str) -> str: 
    digest = sha256(addr.encode("utf-8")) 
    return f"{digest[:4]}...{digest[-4:]}" 