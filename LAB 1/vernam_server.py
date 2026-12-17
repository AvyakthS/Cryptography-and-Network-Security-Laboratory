import socket

HOST = '127.0.0.1'  # Use '0.0.0.0' for LAN connections
PORT = 65432

def vernam_cipher(data_bytes, key_bytes):
    # XOR each byte of data with the corresponding byte of the key
    return bytes([b ^ k for b, k in zip(data_bytes, key_bytes)])

def start_server():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.bind((HOST, PORT))
        server_socket.listen(1)
        print(f"[*] Server listening on {HOST}:{PORT}...")

        conn, addr = server_socket.accept()
        with conn:
            print(f"[+] Connected by {addr}\n")

            while True:
                # Receive packet formatted as: KEY_HEX|CIPHERTEXT_HEX
                packet = conn.recv(8192).decode('utf-8')
                if not packet:
                    break

                key_hex, cipher_hex = packet.split('|')
                key_bytes = bytes.fromhex(key_hex)
                cipher_bytes = bytes.fromhex(cipher_hex)

                print(f"[<-] Key Received (Hex):        {key_hex}")
                print(f"[<-] Ciphertext Received (Hex): {cipher_hex}")

                # Decrypt using XOR
                decrypted_bytes = vernam_cipher(cipher_bytes, key_bytes)
                decrypted_msg = decrypted_bytes.decode('utf-8')
                print(f"[*] Decrypted Plaintext:        {decrypted_msg}")

                # Generate a new key matching the reply length and encrypt
                reply = f"Server received: '{decrypted_msg}'"
                reply_bytes = reply.encode('utf-8')
                
                import os
                reply_key = os.urandom(len(reply_bytes))
                encrypted_reply = vernam_cipher(reply_bytes, reply_key)

                print(f"[->] Sending Reply Key (Hex):   {reply_key.hex()}")
                print(f"[->] Sending Ciphertext (Hex):  {encrypted_reply.hex()}\n")

                out_packet = f"{reply_key.hex()}|{encrypted_reply.hex()}"
                conn.sendall(out_packet.encode('utf-8'))

if __name__ == '__main__':
    start_server()
