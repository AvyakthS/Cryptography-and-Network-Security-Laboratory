import socket

CIPHER_NAME = "HILL CIPHER"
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
# CIPHER-SPECIFIC IMPLEMENTATION: HILL CIPHER
# =============================================================================
def _gcd(a, b):
    while b:
        a, b = b, a % b
    return abs(a)


def _mod_inverse(a, m=26):
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None


def _minor_matrix(matrix, row, col):
    return [
        [matrix[r][c] for c in range(len(matrix)) if c != col]
        for r in range(len(matrix)) if r != row
    ]


def _determinant(matrix):
    n = len(matrix)
    if n == 1:
        return matrix[0][0]
    if n == 2:
        return matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0]
    det = 0
    for c in range(n):
        det += ((-1) ** c) * matrix[0][c] * _determinant(_minor_matrix(matrix, 0, c))
    return det


def _adjugate(matrix):
    n = len(matrix)
    cofactors = []
    for r in range(n):
        cof_row = []
        for c in range(n):
            sign = (-1) ** (r + c)
            cof_row.append(sign * _determinant(_minor_matrix(matrix, r, c)))
        cofactors.append(cof_row)
    return [[cofactors[c][r] for c in range(n)] for r in range(n)]


def _matrix_mod_inverse(matrix, mod=26):
    det = _determinant(matrix)
    det_mod = det % mod
    det_inv = _mod_inverse(det_mod, mod)
    if det_inv is None:
        raise ValueError(f"Matrix is not invertible mod {mod} (det = {det}, det mod {mod} = {det_mod}).")
    adj = _adjugate(matrix)
    inv = [[(det_inv * adj[r][c]) % mod for c in range(len(matrix))] for r in range(len(matrix))]
    return det, det_mod, det_inv, adj, inv


def _print_matrix(title, matrix):
    print(f"{title}:")
    for row in matrix:
        print("  [ " + "  ".join(f"{val:4d}" for val in row) + " ]")


def deserialize_key(raw_key):
    size_str, vals_str = raw_key.strip().split("|")
    n = int(size_str)
    vals = [int(v) for v in vals_str.split(",")]
    if n < 2 or len(vals) != n * n:
        raise ValueError("Matrix dimensions do not match values.")
    matrix = [[vals[r * n + c] % 26 for c in range(n)] for r in range(n)]
    det = _determinant(matrix)
    if _gcd(det % 26, 26) != 1:
        raise ValueError(f"Key matrix not invertible mod 26 (det mod 26 = {det % 26}).")
    return matrix, f"{n}x{n} Key Matrix (det mod 26 = {det % 26})"


def _hill_process(text, key_matrix, decrypt=False):
    mode = "DECRYPTION" if decrypt else "ENCRYPTION"
    n = len(key_matrix)

    print_section(f"HILL {mode} STEPS")
    _print_matrix("Key Matrix (K)", key_matrix)

    if decrypt:
        det, det_mod, det_inv, adj, active_matrix = _matrix_mod_inverse(key_matrix, 26)
        print(f"\nDeterminant det(K)         : {det}")
        print(f"det(K) mod 26              : {det_mod}")
        print(f"Modular Inverse det(K)^-1  : {det_inv}  (since {det_mod} * {det_inv} = {det_mod * det_inv} == 1 mod 26)")
        _print_matrix("\nAdjugate Matrix adj(K)", adj)
        _print_matrix("\nInverse Key Matrix (K^-1 mod 26)", active_matrix)
        formula = "P = (K^-1 * C) mod 26"
    else:
        active_matrix = key_matrix
        formula = "C = (K * P) mod 26"

    cleaned = "".join(c for c in text.upper() if c.isalpha())
    pad_count = (n - (len(cleaned) % n)) % n
    padded = cleaned + ("X" * pad_count)
    blocks = [padded[i:i + n] for i in range(0, len(padded), n)]

    print(f"\nNormalized Text : {cleaned}")
    if pad_count:
        print(f"Padded Text     : {padded} (padded with {pad_count} 'X')")
    print(f"Blocks (size {n}) : {' '.join(blocks)}")
    print(f"Formula         : {formula}\n")

    output_blocks = []
    for b_idx, block in enumerate(blocks, 1):
        vec = [ord(ch) - ord("A") for ch in block]
        res_vec = []
        print(f"Block #{b_idx}: '{block}' -> Vector {vec}")
        for r in range(n):
            terms = [f"{active_matrix[r][c]}*{vec[c]}" for c in range(n)]
            raw_sum = sum(active_matrix[r][c] * vec[c] for c in range(n))
            mod_val = raw_sum % 26
            res_vec.append(mod_val)
            print(f"  Row {r}: ({' + '.join(terms)}) = {raw_sum:4d} -> mod 26 = {mod_val:2d} ('{chr(mod_val + ord('A'))}')")
        out_block = "".join(chr(v + ord("A")) for v in res_vec)
        print(f"  => Result Vector {res_vec} -> '{out_block}'\n")
        output_blocks.append(out_block)

    output = "".join(output_blocks)
    print(f"Output Text     : {output}")
    return output


def encrypt(plaintext, key):
    return _hill_process(plaintext, key, decrypt=False)


def decrypt(ciphertext, key):
    return _hill_process(ciphertext, key, decrypt=True)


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
