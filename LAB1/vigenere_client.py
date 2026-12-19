import socket

CIPHER_NAME = "VIGENERE CIPHER"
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
# CIPHER-SPECIFIC IMPLEMENTATION: VIGENERE CIPHER
# =============================================================================
def get_user_key():
    while True:
        keyword = input("Enter Vigenere Keyword (letters only, e.g., DECEPTIVE): ").strip().upper()
        if keyword and keyword.isalpha():
            return keyword
        print("[!] Invalid keyword. Please enter alphabetic characters only.")


def serialize_key(key):
    return key


def validate_message(message, key):
    if not message:
        return False, "Message cannot be empty."
    return True, ""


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
