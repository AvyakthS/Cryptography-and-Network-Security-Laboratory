import socket

HOST = '127.0.0.1'  # Use '0.0.0.0' for LAN connections
PORT = 65432

def vigenere_cipher(text, key, decrypt=False):
    result = []
    key = key.upper()
    key_index = 0

    for char in text:
        if char.isalpha():
            shift = ord(key[key_index % len(key)]) - ord('A')
            if decrypt:
                shift = -shift
            base = ord('A') if char.isupper() else ord('a')
            shifted = (ord(char) - base + shift) % 26 + base
            result.append(chr(shifted))
            key_index += 1  # Advance key only on alphabetic characters
        else:
            result.append(char)

    return ''.join(result)

def start_server():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.bind((HOST, PORT))
        server_socket.listen(1)
        print(f"[*] Server listening on {HOST}:{PORT}...")

        conn, addr = server_socket.accept()
        with conn:
            print(f"[+] Connected by {addr}")

            # 1. Receive the keyword from the client
            keyword = conn.recv(1024).decode('utf-8')
            if not keyword.isalpha():
                print("[!] Invalid keyword received.")
                return

            print(f"[*] Received Keyword: {keyword}\n")
            conn.sendall(b"KEY_OK")

            # 2. Encrypted communication loop
            while True:
                encrypted_data = conn.recv(4096).decode('utf-8')
                if not encrypted_data:
                    break

                print(f"[<-] Ciphertext Received: {encrypted_data}")

                decrypted_msg = vigenere_cipher(encrypted_data, keyword, decrypt=True)
                print(f"[*] Decrypted Plaintext:  {decrypted_msg}")

                reply = f"Server received: '{decrypted_msg}'"
                encrypted_reply = vigenere_cipher(reply, keyword)
                print(f"[->] Sending Ciphertext:  {encrypted_reply}\n")
                conn.sendall(encrypted_reply.encode('utf-8'))

if __name__ == '__main__':
    start_server()
