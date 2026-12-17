import socket
import os

HOST = '127.0.0.1'  # Server's IP address
PORT = 65432

def vernam_cipher(data_bytes, key_bytes):
    # XOR is symmetric: applying it twice restores the original bytes
    return bytes([b ^ k for b, k in zip(data_bytes, key_bytes)])

def start_client():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
        client_socket.connect((HOST, PORT))
        print(f"[+] Connected to {HOST}:{PORT}. Type 'quit' to exit.\n")

        while True:
            message = input("You: ")
            if message.lower() == 'quit':
                break

            msg_bytes = message.encode('utf-8')

            # Generate a random key of the exact same byte length
            key_bytes = os.urandom(len(msg_bytes))
            cipher_bytes = vernam_cipher(msg_bytes, key_bytes)

            print(f"[->] Generated Key (Hex):       {key_bytes.hex()}")
            print(f"[->] Sending Ciphertext (Hex):  {cipher_bytes.hex()}")

            # Send both key and ciphertext separated by '|'
            packet = f"{key_bytes.hex()}|{cipher_bytes.hex()}"
            client_socket.sendall(packet.encode('utf-8'))

            # Receive and decrypt server response
            reply_packet = client_socket.recv(8192).decode('utf-8')
            if not reply_packet:
                break

            reply_key_hex, reply_cipher_hex = reply_packet.split('|')
            reply_key = bytes.fromhex(reply_key_hex)
            reply_cipher = bytes.fromhex(reply_cipher_hex)

            print(f"[<-] Reply Key Received (Hex):  {reply_key_hex}")
            print(f"[<-] Ciphertext Received (Hex): {reply_cipher_hex}")

            decrypted_reply = vernam_cipher(reply_cipher, reply_key).decode('utf-8')
            print(f"[*] Decrypted Reply:            {decrypted_reply}\n")

if __name__ == '__main__':
    start_client()
