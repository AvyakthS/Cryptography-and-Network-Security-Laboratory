import socket

CIPHER_NAME = "VERNAM CIPHER"
HOST = "127.0.0.1"  # Server's IP address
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
def get_user_key():
    while True:
        key = input("Enter Vernam Key (must be >= length of your messages): ")
        if key:
            print(f"[*] Key accepted ({len(key.encode('utf-8'))} bytes max message length).")
            return key
        print("[!] Key cannot be empty.")


def serialize_key(key):
    return key


def validate_message(message, key):
    if not message:
        return False, "Message cannot be empty."
    msg_len = len(message.encode("utf-8"))
    key_len = len(key.encode("utf-8"))
    if msg_len > key_len:
        return False, f"Message ({msg_len} bytes) exceeds Vernam key length ({key_len} bytes)."
    return True, ""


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
# COMMON CLIENT LOGIC (UNIFORM ACROSS ALL PROGRAMS)
# =============================================================================
def start_client():
    print_banner(f"{CIPHER_NAME} - TCP CLIENT")
    key = get_user_key()

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
            client_socket.connect((HOST, PORT))
            print(f"[+] Connected to server at {HOST}:{PORT}")

            serialized = serialize_key(key)
            send_packet(client_socket, serialized)
            print(f"[*] Sent Key Payload     : {serialized}")

            ack = recv_packet(client_socket)
            if ack != "KEY_OK":
                print("[!] Server rejected or failed to acknowledge the key.")
                return

            print("[*] Handshake complete. Type 'quit' to exit.\n")

            msg_count = 0
            while True:
                message = input("Enter message (or 'quit' to exit): ")
                if message.lower() == "quit":
                    print("[*] Closing connection.")
                    break

                valid, err_msg = validate_message(message, key)
                if not valid:
                    print(f"[!] {err_msg}\n")
                    continue

                msg_count += 1
                print_banner(f"MESSAGE #{msg_count} EXCHANGE")

                encrypted_msg = encrypt(message, key)
                print(f"\n[->] Sending Ciphertext  : {encrypted_msg}")
                send_packet(client_socket, encrypted_msg)

                encrypted_reply = recv_packet(client_socket)
                if encrypted_reply is None:
                    print("[!] Server closed the connection.")
                    break

                print(f"\n[<-] Ciphertext Received : {encrypted_reply}")
                decrypted_reply = decrypt(encrypted_reply, key)
                print(f"\n[*] Decrypted Reply      : {decrypted_reply}\n")
    except ConnectionRefusedError:
        print(f"[!] Could not connect to {HOST}:{PORT}. Start the server first.")
    except KeyboardInterrupt:
        print("\n[*] Client stopped by user.")
    except OSError as err:
        print(f"[!] Socket error: {err}")


if __name__ == "__main__":
    start_client()
