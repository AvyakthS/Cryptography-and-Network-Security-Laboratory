import socket

CIPHER_NAME = "ROW-COLUMN TRANSPOSITION CIPHER"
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
# CIPHER-SPECIFIC IMPLEMENTATION: ROW-COLUMN TRANSPOSITION CIPHER
# =============================================================================
def _get_column_order(key):
    indexed = sorted(enumerate(key), key=lambda item: (item[1], item[0]))
    read_order = [col_idx for col_idx, _ in indexed]
    ranks = [0] * len(key)
    for rank, col_idx in enumerate(read_order, 1):
        ranks[col_idx] = rank
    return ranks, read_order


def _print_transposition_matrix(key, ranks, matrix):
    cols = len(key)
    border = "       +" + "---+" * cols
    print("       " + "".join(f"  {ch} " for ch in key) + "  (Key)")
    print("       " + "".join(f" {r:2d} " for r in ranks) + "  (Rank)")
    print(border)
    for r, row in enumerate(matrix):
        cells = "|".join(f" {'_' if ch == ' ' else ch} " for ch in row)
        print(f" Row {r:2d}|{cells}|")
        print(border)


def get_user_key():
    while True:
        key = input("Enter Transposition Key (keyword or digits, e.g., HACK or 4312567): ").strip().upper()
        if len(key) >= 2 and key.isalnum():
            ranks, _ = _get_column_order(key)
            print(f"[*] Key '{key}' accepted (Column Ranks: {ranks}).")
            return key
        print("[!] Key must contain at least 2 alphanumeric characters with no spaces.")


def serialize_key(key):
    return key


def validate_message(message, key):
    if not message:
        return False, "Message cannot be empty."
    return True, ""


def encrypt(plaintext, key):
    cols = len(key)
    ranks, read_order = _get_column_order(key)
    pad_count = (cols - (len(plaintext) % cols)) % cols
    padded = plaintext + ("X" * pad_count)
    rows = len(padded) // cols

    matrix = [list(padded[r * cols:(r + 1) * cols]) for r in range(rows)]

    print_section("ROW-COLUMN TRANSPOSITION ENCRYPTION STEPS")
    print(f"Input Text     : {plaintext} (length = {len(plaintext)})")
    print(f"Key            : {key} ({cols} columns)")
    print(f"Column Ranks   : {ranks}")
    print(f"Read Col Order : {read_order} (0-indexed)")
    if pad_count:
        print(f"Padded Text    : {padded} (padded with {pad_count} 'X')")
    print(f"Matrix Size    : {rows} rows x {cols} cols\n")

    print("Step 1 - Fill Matrix Row by Row ('_' = space):")
    _print_transposition_matrix(key, ranks, matrix)

    print("\nStep 2 - Read Columns in Rank Order:")
    col_chunks = []
    for rank, col_idx in enumerate(read_order, 1):
        col_str = "".join(matrix[r][col_idx] for r in range(rows))
        col_chunks.append(col_str)
        print(f"  Rank {rank:2d} (Col {col_idx}, Key '{key[col_idx]}'): '{col_str}'")

    ciphertext = "".join(col_chunks)
    print(f"\nOutput Text    : {ciphertext}")
    return ciphertext


def decrypt(ciphertext, key):
    cols = len(key)
    ranks, read_order = _get_column_order(key)
    rows = len(ciphertext) // cols

    print_section("ROW-COLUMN TRANSPOSITION DECRYPTION STEPS")
    print(f"Ciphertext In  : {ciphertext} (length = {len(ciphertext)})")
    print(f"Key            : {key} ({cols} columns)")
    print(f"Column Ranks   : {ranks}")
    print(f"Fill Col Order : {read_order} (0-indexed)")
    print(f"Matrix Size    : {rows} rows x {cols} cols\n")

    matrix = [["" for _ in range(cols)] for _ in range(rows)]
    print("Step 1 - Split Ciphertext into Columns by Rank Order:")
    idx = 0
    for rank, col_idx in enumerate(read_order, 1):
        chunk = ciphertext[idx:idx + rows]
        idx += rows
        print(f"  Rank {rank:2d} (Col {col_idx}, Key '{key[col_idx]}'): '{chunk}'")
        for r in range(rows):
            matrix[r][col_idx] = chunk[r]

    print("\nStep 2 - Reconstructed Matrix ('_' = space):")
    _print_transposition_matrix(key, ranks, matrix)

    print("\nStep 3 - Read Matrix Row by Row:")
    row_strings = []
    for r, row in enumerate(matrix):
        row_str = "".join(row)
        row_strings.append(row_str)
        print(f"  Row {r:2d}: '{row_str}'")

    plaintext = "".join(row_strings)
    print(f"\nOutput Text    : {plaintext}")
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
