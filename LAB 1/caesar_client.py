import socket
import random

HOST = '127.0.0.1'  # Server's IP address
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

def start_client():
    # Generate a random shift key between 1 and 25
    shift_key = random.randint(1, 25)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
        client_socket.connect((HOST, PORT))
        print(f"[+] Connected to {HOST}:{PORT}")

        # 1. Send the shift key to the server
        client_socket.sendall(str(shift_key).encode('utf-8'))
        print(f"[*] Sent Shift Key: {shift_key}")

        ack = client_socket.recv(1024)
        if ack != b"KEY_OK":
            print("[!] Server did not acknowledge the key.")
            return

        print("[*] Handshake complete. Type 'quit' to exit.\n")

        # 2. Encrypted communication loop
        while True:
            message = input("You: ")
            if message.lower() == 'quit':
                break

            # Encrypt and display outgoing ciphertext
            encrypted_msg = caesar_cipher(message, shift_key)
            print(f"[->] Sending Ciphertext:  {encrypted_msg}")
            client_socket.sendall(encrypted_msg.encode('utf-8'))

            # Receive, display, and decrypt server response
            encrypted_reply = client_socket.recv(4096).decode('utf-8')
            if not encrypted_reply:
                break

            print(f"[<-] Ciphertext Received: {encrypted_reply}")
            decrypted_reply = caesar_cipher(encrypted_reply, shift_key, decrypt=True)
            print(f"[*] Decrypted Reply:      {decrypted_reply}\n")

if __name__ == '__main__':
    start_client()
