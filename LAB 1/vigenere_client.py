import socket
import random
import string

HOST = '127.0.0.1'  # Server's IP address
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
            key_index += 1
        else:
            result.append(char)

    return ''.join(result)

def start_client():
    # Generate a random 6-letter uppercase keyword
    keyword = ''.join(random.choices(string.ascii_uppercase, k=6))

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
        client_socket.connect((HOST, PORT))
        print(f"[+] Connected to {HOST}:{PORT}")

        # 1. Send the keyword to the server
        client_socket.sendall(keyword.encode('utf-8'))
        print(f"[*] Sent Keyword: {keyword}")

        ack = client_socket.recv(1024)
        if ack != b"KEY_OK":
            print("[!] Server did not acknowledge the keyword.")
            return

        print("[*] Handshake complete. Type 'quit' to exit.\n")

        # 2. Encrypted communication loop
        while True:
            message = input("You: ")
            if message.lower() == 'quit':
                break

            encrypted_msg = vigenere_cipher(message, keyword)
            print(f"[->] Sending Ciphertext:  {encrypted_msg}")
            client_socket.sendall(encrypted_msg.encode('utf-8'))

            encrypted_reply = client_socket.recv(4096).decode('utf-8')
            if not encrypted_reply:
                break

            print(f"[<-] Ciphertext Received: {encrypted_reply}")
            decrypted_reply = vigenere_cipher(encrypted_reply, keyword, decrypt=True)
            print(f"[*] Decrypted Reply:      {decrypted_reply}\n")

if __name__ == '__main__':
    start_client()
