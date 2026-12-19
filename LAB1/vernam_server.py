import socket

CIPHER_NAME = "VERNAM CIPHER"
HOST = "127.0.0.1"  # Use "0.0.0.0" for LAN connections
PORT = 65432
BUFFER_SIZE = 4096


# =============================================================================
# COMMON FORMATTING & NETWORKING UTILITIES (UNIFORM ACROSS ALL PROGRAMS)
# =============================================================================
def print_banner(title):
    line = "=" * 72
    print(f"\n{line}\n{title.center(72)}\n{line}")


def print_section(title):
    print(f"\n--- {title} " + "-" * max(0, 67 - len(title)))


def send_packet(sock, data):
    payload = data.encode("utf-8")
    header = f"{len(payload)}\n".encode("utf-8")
    sock.sendall(header + payload)


def recv_packet(sock):
    header = b""
    while not header.endswith(b"\n"):
        chunk = sock.recv(1)
        if not chunk:
            return None
        header += chunk
    length = int(header.decode("utf-8").strip())
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(min(BUFFER_SIZE, length - len(payload)))
        if not chunk:
            return None
        payload += chunk
    return payload.decode("utf-8")


# =============================================================================
# CIPHER-SPECIFIC IMPLEMENTATION: VERNAM CIPHER
# =============================================================================
def deserialize_key(raw_key):
    if not raw_key:
        raise ValueError("Key cannot be empty.")
    key_bytes = raw_key.encode("utf-8")
    return raw_key, f"'{raw_key}' ({len(key_bytes)} bytes, Hex: {key_bytes.hex()})"


def _vernam_xor(data_bytes, key_bytes, mode):
    active_key = key_bytes[:len(data_bytes)]

    print_section(f"VERNAM {mode} STEPS (BITWISE XOR)")
    print(f"Input (Hex)    : {data_bytes.hex()}")
    print(f"Active Key Hex : {active_key.hex()} ({len(active_key)} bytes used)\n")
    print(f"{'Idx':<4} | {'InHex':<5} | {'In (Binary)':<11} | {'KeyHex':<6} | {'Key (Binary)':<12} | {'XOR (Binary)':<12} | {'OutHex':<6} | {'Char'}")
    print("-" * 76)

    result_bytes = bytearray()
    for idx, (b, k) in enumerate(zip(data_bytes, active_key)):
        x = b ^ k
        result_bytes.append(x)
        printable = chr(x) if 32 <= x <= 126 else "."
        print(f"{idx:<4} | {b:02x}    | {b:08b}    | {k:02x}     | {k:08b}     | {x:08b}     | {x:02x}     | {printable}")

    print("-" * 76)
    return bytes(result_bytes)


def encrypt(plaintext, key):
    plain_bytes = plaintext.encode("utf-8")
    key_bytes = key.encode("utf-8")
    cipher_bytes = _vernam_xor(plain_bytes, key_bytes, "ENCRYPTION")
    cipher_hex = cipher_bytes.hex()
    print(f"Ciphertext Hex : {cipher_hex}")
    return cipher_hex


def decrypt(ciphertext, key):
    cipher_bytes = bytes.fromhex(ciphertext)
    key_bytes = key.encode("utf-8")
    plain_bytes = _vernam_xor(cipher_bytes, key_bytes, "DECRYPTION")
    plaintext = plain_bytes.decode("utf-8", errors="replace")
    print(f"Plaintext Out  : {plaintext}")
    return plaintext


# =============================================================================
# COMMON SERVER LOGIC (UNIFORM ACROSS ALL PROGRAMS)
# =============================================================================
def start_server():
    print_banner(f"{CIPHER_NAME} - TCP SERVER")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_socket.bind((HOST, PORT))
            server_socket.listen(1)
            print(f"[*] Server listening on {HOST}:{PORT}...")

            conn, addr = server_socket.accept()
            with conn:
                print(f"[+] Client connected from {addr[0]}:{addr[1]}")

                raw_key = recv_packet(conn)
                if raw_key is None:
                    print("[!] Client disconnected before sending key.")
                    return

                try:
                    key, key_display = deserialize_key(raw_key)
                except ValueError as err:
                    print(f"[!] Invalid key received: {err}")
                    send_packet(conn, "KEY_ERR")
                    return

                print(f"[*] Received Key: {key_display}")
                send_packet(conn, "KEY_OK")
                print("[*] Handshake complete. Waiting for client messages...")

                msg_count = 0
                while True:
                    encrypted_data = recv_packet(conn)
                    if encrypted_data is None:
                        print("\n[*] Client disconnected. Shutting down server.")
                        break

                    msg_count += 1
                    print_banner(f"MESSAGE #{msg_count} RECEIVED FROM CLIENT")
                    print(f"[<-] Ciphertext Received : {encrypted_data}")

                    decrypted_msg = decrypt(encrypted_data, key)
                    print(f"\n[*] Decrypted Plaintext  : {decrypted_msg}")

                    encrypted_reply = encrypt(decrypted_msg, key)
                    print(f"\n[->] Sending Ciphertext  : {encrypted_reply}")
                    send_packet(conn, encrypted_reply)
    except KeyboardInterrupt:
        print("\n[*] Server stopped by user.")
    except OSError as err:
        print(f"[!] Socket error: {err}")


if __name__ == "__main__":
    start_server()
