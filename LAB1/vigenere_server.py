import socket

CIPHER_NAME = "VIGENERE CIPHER"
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
# CIPHER-SPECIFIC IMPLEMENTATION: VIGENERE CIPHER
# =============================================================================
def deserialize_key(raw_key):
    cleaned = raw_key.strip().upper()
    if not cleaned or not cleaned.isalpha():
        raise ValueError("Keyword must contain only alphabetic characters.")
    return cleaned, f"Keyword = '{cleaned}'"


def _vigenere_process(text, key, decrypt=False):
    mode = "DECRYPTION" if decrypt else "ENCRYPTION"
    sign = "-" if decrypt else "+"
    key = key.upper()

    expanded_key = []
    k_idx = 0
    for char in text:
        if char.isalpha():
            expanded_key.append(key[k_idx % len(key)])
            k_idx += 1
        else:
            expanded_key.append(" ")
    keystream = "".join(expanded_key)

    print_section(f"VIGENERE {mode} STEPS")
    print(f"Input Text     : {text}")
    print(f"Keyword        : {key}")
    print(f"Keystream      : {keystream}")
    print(f"Formula        : Out = (In {sign} Key) mod 26\n")
    print(f"{'Idx':<4} | {'Char':<4} | {'In':<3} | {'Key':<3} | {'K':<3} | {'Calculation':<19} | {'Res':<3} | {'Out'}")
    print("-" * 62)

    result = []
    k_idx = 0
    for idx, char in enumerate(text):
        if char.isalpha():
            k_char = key[k_idx % len(key)]
            k_val = ord(k_char) - ord("A")
            shift = -k_val if decrypt else k_val
            base = ord("A") if char.isupper() else ord("a")
            in_val = ord(char) - base
            res_val = (in_val + shift) % 26
            out_char = chr(res_val + base)
            calc = f"({in_val:2d} {sign} {k_val:2d}) mod 26"
            print(f"{idx:<4} | {char:<4} | {in_val:<3} | {k_char:<3} | {k_val:<3} | {calc:<19} | {res_val:<3} | {out_char}")
            result.append(out_char)
            k_idx += 1
        else:
            print(f"{idx:<4} | {repr(char):<4} | {'-':<3} | {'-':<3} | {'-':<3} | {'Non-alpha (kept)':<19} | {'-':<3} | {repr(char)}")
            result.append(char)

    output = "".join(result)
    print("-" * 62)
    print(f"Output Text    : {output}")
    return output


def encrypt(plaintext, key):
    return _vigenere_process(plaintext, key, decrypt=False)


def decrypt(ciphertext, key):
    return _vigenere_process(ciphertext, key, decrypt=True)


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
