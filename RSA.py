import math

def RSA():



    return

def generate_key():
    return


def encrypt(message, p, q, e, d):
    if p <= 1 or q <= 1:
        return 0
    else:

        for i in range(2, int(p ** 0.5) + 1):
            if p % i == 0:
                return 0
        for i in range(2, int(q ** 0.5) + 1):
            if q % i == 0:
                return 0
    n = p*q
    phi = (p-1)*(q-1)

    while len(message) > n:
        save = []

    if e > phi:
        a = e
        b = phi
        gcd = e
    elif e < phi:
        b = e
        a = phi
        gcd = phi
    else:
        return 0
    while gcd != 1:
        if gcd == 1:
            break
        elif gcd == 0:
            return 0
        else:
            gcd = a%b
            a = b
            b = gcd

    if (e*d-1)/(p-1)*(q-1) != int((e*d-1)/(p-1)*(q-1)):
        return 0

    encoded_message = message
    m = encoded_message
    c = m**e%n
    cipher_message = c
    return cipher_message, n, e, d
def decrypt(cipher_message, n, d):
    while len(cipher_message) < n:
        save = []

    c = cipher_message
    m = c**d%n
    message = m
    return message