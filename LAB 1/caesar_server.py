import socket

HOST = '127.0.0.1'  # Use '0.0.0.0' for LAN connections
PORT = 65432

def caesar_cipher(text, shift, decrypt=False):
    if decrypt:
        shift = -shift
    result = []
    for char in text:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            shifted = (ord(char) - base + shift) % 26 + base
            result.append(chr(shifted))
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

            # 1. Receive the shift key from the client
            key_data = conn.recv(1024).decode('utf-8')
            if not key_data.isdigit():
                print("[!] Invalid key received.")
                return

            shift_key = int(key_data)
            print(f"[*] Received Shift Key: {shift_key}\n")

            # Confirm key receipt
            conn.sendall(b"KEY_OK")

            # 2. Encrypted communication loop
            while True:
                encrypted_data = conn.recv(4096).decode('utf-8')
                if not encrypted_data:
                    break

                # Display received ciphertext
                print(f"[<-] Ciphertext Received: {encrypted_data}")

                # Decrypt using the received shift key
                decrypted_msg = caesar_cipher(encrypted_data, shift_key, decrypt=True)
                print(f"[*] Decrypted Plaintext:  {decrypted_msg}")

                # Encrypt and send reply using the same key
                reply = f"Server received: '{decrypted_msg}'"
                encrypted_reply = caesar_cipher(reply, shift_key)
                print(f"[->] Sending Ciphertext:  {encrypted_reply}\n")
                conn.sendall(encrypted_reply.encode('utf-8'))

if __name__ == '__main__':
    start_server()
