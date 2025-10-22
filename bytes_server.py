#!/usr/bin/env python3
from flask import Flask, request, jsonify
import os, json, base64
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad

app = Flask(__name__)

def generate_aes_key(key_len=16):
    return os.urandom(key_len)

def aes_cbc_encrypt_with_iv(plaintext_bytes, key_bytes, iv=None):
    if iv is None:
        iv = os.urandom(16)
    cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(plaintext_bytes, AES.block_size))
    return iv + ct  # prefix IV

def rsa_encrypt_key(aes_key_bytes, pubkey_pem_path):
    pub = RSA.import_key(open(pubkey_pem_path, "rb").read())
    cipher = PKCS1_v1_5.new(pub)
    return cipher.encrypt(aes_key_bytes)

@app.route('/encrypt')
def encrypt():
    email = request.args.get('email')
    password = request.args.get('password')
    if not email or not password:
        return jsonify({"error": "Missing email or password parameter"}), 400

    payload_obj = {"email": email, "password": password}
    plaintext = json.dumps(payload_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    aes_key = generate_aes_key(16)
    iv_prefixed_ct = aes_cbc_encrypt_with_iv(plaintext, aes_key)
    data_b64 = base64.b64encode(iv_prefixed_ct).decode()

    try:
        enc_key = rsa_encrypt_key(aes_key, "public.pem")
    except Exception as e:
        return jsonify({"error": f"Failed to encrypt AES key: {str(e)}"}), 500

    key_b64 = base64.b64encode(enc_key).decode()

    return jsonify({"data": data_b64, "key": key_b64})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000)
