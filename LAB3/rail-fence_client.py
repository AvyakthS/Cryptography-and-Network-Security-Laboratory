import socket

CIPHER_NAME = "RAIL FENCE CIPHER"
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
# CIPHER-SPECIFIC IMPLEMENTATION: RAIL FENCE CIPHER
# =============================================================================
def get_user_key():
    while True:
        raw = input("Enter number of Rails / Depth (integer >= 2, e.g., 3): ").strip()
        try:
            rails = int(raw)
            if rails >= 2:
                return rails
            print("[!] Number of rails must be at least 2.")
        except ValueError:
            print("[!] Invalid input. Please enter an integer >= 2.")


def serialize_key(key):
    return str(key)


def validate_message(message, key):
    if not message:
        return False, "Message cannot be empty."
    return True, ""


def _zigzag_positions(length, rails):
    positions = []
    row = 0
    direction = 1
    for col in range(length):
        positions.append((row, col))
        if row == 0:
            direction = 1
        elif row == rails - 1:
            direction = -1
        row += direction
    return positions


def _print_rail_grid(grid):
    print("Rail Fence Grid ('.' = empty, '_' = space):")
    for r, row in enumerate(grid):
        formatted = " ".join("_" if ch == " " else ch for ch in row)
        print(f"  Rail {r} | {formatted}")


def encrypt(plaintext, key):
    rails = key
    n = len(plaintext)
    positions = _zigzag_positions(n, rails)

    grid = [["." for _ in range(n)] for _ in range(rails)]
    rail_chars = [[] for _ in range(rails)]
    for (r, c), ch in zip(positions, plaintext):
        grid[r][c] = ch
        rail_chars[r].append(ch)

    print_section("RAIL FENCE ENCRYPTION STEPS")
    print(f"Input Text     : {plaintext} (length = {n})")
    print(f"Rails (Depth)  : {rails}")
    print(f"Zig-Zag Rails  : {[r for r, _ in positions]}\n")
    _print_rail_grid(grid)

    print("\nReading Rail by Rail:")
    for r, chars in enumerate(rail_chars):
        print(f"  Rail {r} ({len(chars):2d} chars): '{''.join(chars)}'")

    ciphertext = "".join("".join(chars) for chars in rail_chars)
    print(f"\nOutput Text    : {ciphertext}")
    return ciphertext


def decrypt(ciphertext, key):
    rails = key
    n = len(ciphertext)
    positions = _zigzag_positions(n, rails)

    marker_grid = [["." for _ in range(n)] for _ in range(rails)]
    rail_counts = [0] * rails
    for r, c in positions:
        marker_grid[r][c] = "*"
        rail_counts[r] += 1

    print_section("RAIL FENCE DECRYPTION STEPS")
    print(f"Ciphertext In  : {ciphertext} (length = {n})")
    print(f"Rails (Depth)  : {rails}")
    print(f"Chars per Rail : {rail_counts}\n")

    print("Step 1 - Zig-Zag Pattern Markers:")
    _print_rail_grid(marker_grid)

    print("\nStep 2 - Slicing Ciphertext into Rails:")
    rail_slices = []
    idx = 0
    for r, count in enumerate(rail_counts):
        chunk = ciphertext[idx:idx + count]
        rail_slices.append(chunk)
        print(f"  Rail {r} ({count:2d} chars): '{chunk}'")
        idx += count

    grid = [["." for _ in range(n)] for _ in range(rails)]
    for r in range(rails):
        slice_idx = 0
        for c in range(n):
            if marker_grid[r][c] == "*":
                grid[r][c] = rail_slices[r][slice_idx]
                slice_idx += 1

    print("\nStep 3 - Reconstructed Rail Fence Grid:")
    _print_rail_grid(grid)

    plaintext = "".join(grid[r][c] for r, c in positions)
    print(f"\nStep 4 - Zig-Zag Readout: {plaintext}")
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
