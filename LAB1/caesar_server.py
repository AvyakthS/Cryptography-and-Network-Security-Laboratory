import socket

CIPHER_NAME = "CAESAR CIPHER"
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
# CIPHER-SPECIFIC IMPLEMENTATION: CAESAR CIPHER
# =============================================================================
def deserialize_key(raw_key):
    shift = int(raw_key.strip())
    return shift, f"Shift = {shift} (Effective Shift mod 26 = {shift % 26})"


def _caesar_process(text, shift, decrypt=False):
    mode = "DECRYPTION" if decrypt else "ENCRYPTION"
    eff_shift = shift % 26
    sign = "-" if decrypt else "+"
    delta = -eff_shift if decrypt else eff_shift

    print_section(f"CAESAR {mode} STEPS")
    print(f"Input Text     : {text}")
    print(f"Shift Key (K)  : {shift} (mod 26 = {eff_shift})")
    print(f"Formula        : Out = (In {sign} {eff_shift}) mod 26\n")
    print(f"{'Idx':<4} | {'Char':<4} | {'Num':<4} | {'Calculation':<19} | {'New':<4} | {'Out':<4}")
    print("-" * 55)

    result = []
    for idx, char in enumerate(text):
        if char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            num = ord(char) - base
            new_num = (num + delta) % 26
            out_char = chr(new_num + base)
            calc = f"({num:2d} {sign} {eff_shift:2d}) mod 26"
            print(f"{idx:<4} | {char:<4} | {num:<4} | {calc:<19} | {new_num:<4} | {out_char:<4}")
            result.append(out_char)
        else:
            print(f"{idx:<4} | {repr(char):<4} | {'-':<4} | {'Non-alpha (kept)':<19} | {'-':<4} | {repr(char):<4}")
            result.append(char)

    output = "".join(result)
    print("-" * 55)
    print(f"Output Text    : {output}")
    return output


def encrypt(plaintext, key):
    return _caesar_process(plaintext, key, decrypt=False)


def decrypt(ciphertext, key):
    return _caesar_process(ciphertext, key, decrypt=True)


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
