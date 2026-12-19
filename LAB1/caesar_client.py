import socket

CIPHER_NAME = "CAESAR CIPHER"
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
# CIPHER-SPECIFIC IMPLEMENTATION: CAESAR CIPHER
# =============================================================================
def get_user_key():
    while True:
        raw = input("Enter Caesar Shift Key (integer, e.g., 3): ").strip()
        try:
            return int(raw)
        except ValueError:
            print("[!] Invalid input. Please enter a valid integer.")


def serialize_key(key):
    return str(key)


def validate_message(message, key):
    if not message:
        return False, "Message cannot be empty."
    return True, ""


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
