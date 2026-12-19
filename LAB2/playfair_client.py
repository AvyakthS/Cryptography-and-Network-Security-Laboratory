import socket

CIPHER_NAME = "PLAYFAIR CIPHER"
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
# CIPHER-SPECIFIC IMPLEMENTATION: PLAYFAIR CIPHER
# =============================================================================
def _build_playfair_matrix(keyword):
    sanitized = "".join(c for c in keyword.upper() if c.isalpha()).replace("J", "I")
    seen = set()
    letters = []
    for ch in sanitized + "ABCDEFGHIKLMNOPQRSTUVWXYZ":
        if ch not in seen:
            seen.add(ch)
            letters.append(ch)
    matrix = [letters[i:i + 5] for i in range(0, 25, 5)]
    pos = {matrix[r][c]: (r, c) for r in range(5) for c in range(5)}
    return matrix, pos, sanitized


def _print_matrix(matrix):
    print("5x5 Key Matrix (I/J combined):")
    print("     0   1   2   3   4")
    print("   +---+---+---+---+---+")
    for r, row in enumerate(matrix):
        cells = " | ".join("I/J" if c == "I" else f" {c} " for c in row)
        print(f" {r} |{cells}|")
        print("   +---+---+---+---+---+")


def _prepare_digraphs(text, for_encryption=True):
    cleaned = "".join(c for c in text.upper() if c.isalpha()).replace("J", "I")
    if not for_encryption:
        digraphs = [cleaned[i:i + 2] for i in range(0, len(cleaned), 2)]
        return cleaned, digraphs

    digraphs = []
    i = 0
    while i < len(cleaned):
        a = cleaned[i]
        if i + 1 < len(cleaned):
            b = cleaned[i + 1]
            if a == b:
                filler = "Q" if a == "X" else "X"
                digraphs.append(a + filler)
                i += 1
            else:
                digraphs.append(a + b)
                i += 2
        else:
            pad = "Z" if a == "X" else "X"
            digraphs.append(a + pad)
            i += 1
    return cleaned, digraphs


def get_user_key():
    while True:
        raw = input("Enter Playfair Keyword (e.g., MONARCHY): ").strip()
        cleaned = "".join(c for c in raw.upper() if c.isalpha())
        if cleaned:
            return cleaned
        print("[!] Keyword must contain at least one alphabetic letter.")


def serialize_key(key):
    return key


def validate_message(message, key):
    cleaned = "".join(c for c in message if c.isalpha())
    if not cleaned:
        return False, "Message must contain at least one alphabetic letter."
    return True, ""


def _playfair_process(text, key, decrypt=False):
    mode = "DECRYPTION" if decrypt else "ENCRYPTION"
    step = -1 if decrypt else 1
    matrix, pos, sanitized_key = _build_playfair_matrix(key)
    cleaned_text, digraphs = _prepare_digraphs(text, for_encryption=not decrypt)

    print_section(f"PLAYFAIR {mode} STEPS")
    print(f"Sanitized Key  : {sanitized_key}")
    _print_matrix(matrix)
    print(f"\nNormalized In  : {cleaned_text}")
    print(f"Digraphs       : {' '.join(digraphs)}\n")
    print(f"{'Pair':<5} | {'Pos 1':<6} | {'Pos 2':<6} | {'Rule Applied':<14} | {'New 1':<6} | {'New 2':<6} | {'Out'}")
    print("-" * 66)

    result = []
    for pair in digraphs:
        a, b = pair[0], pair[1]
        r1, c1 = pos[a]
        r2, c2 = pos[b]

        if r1 == r2:
            nr1, nc1 = r1, (c1 + step) % 5
            nr2, nc2 = r2, (c2 + step) % 5
            rule = "Same Row"
        elif c1 == c2:
            nr1, nc1 = (r1 + step) % 5, c1
            nr2, nc2 = (r2 + step) % 5, c2
            rule = "Same Column"
        else:
            nr1, nc1 = r1, c2
            nr2, nc2 = r2, c1
            rule = "Rectangle"

        out_pair = matrix[nr1][nc1] + matrix[nr2][nc2]
        print(f"{pair:<5} | ({r1},{c1})  | ({r2},{c2})  | {rule:<14} | ({nr1},{nc1})  | ({nr2},{nc2})  | {out_pair}")
        result.append(out_pair)

    output = "".join(result)
    print("-" * 66)
    print(f"Output Text    : {output}")
    return output


def encrypt(plaintext, key):
    return _playfair_process(plaintext, key, decrypt=False)


def decrypt(ciphertext, key):
    return _playfair_process(ciphertext, key, decrypt=True)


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
