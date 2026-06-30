from threading import Thread, Lock
from select import select
from socket import socket
import encryptions
import database as db
import filebase as fb
from json import dumps, loads


# thread_type: 0 - auth (authentication), 1 - worker (normal requests)
class Worker:

    def __init__(self, thread_type, i_d, server):
        self.lock = Lock()
        self.sockets = {}
        self.running = True
        self.type = thread_type
        self.id = i_d
        self.server = server

        self.running_thread = Thread(target=self.run, daemon=True)
        self.running_thread.start()

    def run(self):
        while self.running:
            r_list, _, _ = select(list(self.sockets.keys()), [], [])
            for sock in r_list:
                self.handle(sock)

        for sock in self.sockets:
            sock.close()

    def add_user(self, sock, username, aes_key):
        if self.type == 0:
            with self.lock:
                self.sockets[sock] = aes_key
        elif self.type == 1:
            with self.lock:
                self.sockets[sock] = {"username": username, "aes_key": aes_key}

    def remove_user(self, sock):
        with self.lock:
            return self.sockets.pop(sock, None)

    def handle(self, sock):
        request = self.recv_msg(sock)
        if request[0] & 0b1000 == 0b1000:
            self.server.remove_user(sock)
            sock.close()

        method = (request[0] & 0b111) + 1
        info = loads(request[1:])
        if self.type == 0:
            if method == 1:  # sign in
                username = info["username"]
                password = info["password"]
                if not db.is_user_exist(username):
                    db.add_user(username, password)
                    fb.add_user(username)

                    response = {"code": "0", "text": "User created successfully"}
                    self.send_msg(sock, dumps(response).encode())
                    self.server.add_authenticated_user(sock, username)
                else:
                    response = {"code": "1", "text": "Username already exists"}
                    self.send_msg(sock, dumps(response).encode())
            elif method == 2:  # log in
                username = info["username"]
                password = info["password"]
                if db.is_exist(username, password):
                    response = {"code": "0", "text": "Logged in successfully"}
                    self.send_msg(sock, dumps(response).encode())
                    self.server.add_authenticated_user(sock, username)
                else:
                    response = {"code": "1", "text": "Wrong username or password"}
                    self.send_msg(sock, dumps(response).encode())
            else:
                response = {"code": "1", "text": "Method unsupported at this time"}
                self.send_msg(sock, dumps(response).encode())
        else:
            if method == 3:  # set file
                filename = info["filename"]
                self.recv_file(sock, filename)
                response = {"code": "0", "text": "File received successfully"}
                self.send_msg(sock, dumps(response).encode())
            elif method == 4:  # get file
                filename = info["filename"]
                if fb.is_file_exist(self.sockets[sock]["username"], filename):
                    self.send_file(sock, filename)
                    response = {"code": "0", "text": "File sent Successfully"}
                    self.send_msg(sock, dumps(response).encode())
                else:
                    response = {"code": "0", "text": "File not found"}
                    self.send_msg(sock, dumps(response).encode())
            elif method == 5:  # delete file
                filename = info["filename"]
                if fb.is_file_exist(self.sockets[sock]["username"], filename):
                    fb.delete_file(self.sockets[sock]["username"], filename)
                    response = {"code": "0", "text": "File deleted successfully"}
                    self.send_msg(sock, dumps(response).encode())
                else:
                    response = {"code": "1", "text": "File not found"}
                    self.send_msg(sock, dumps(response).encode())
            elif method == 6:  # list files
                username = self.sockets[sock]["username"]
                user_files = fb.list_files(username)
                if len(user_files) == 0:
                    response = {"code": "0", "text": "No files yet"}
                else:
                    response = {"code": "0", "text": "Files:\n- " + "\n- ".join(user_files)}
                self.send_msg(sock, dumps(response).encode())
            elif method == 7:  # change password
                username = self.sockets[sock]["username"]
                old_password = info["old-password"]
                new_password = info["new-password"]
                if db.is_exist(username, old_password):
                    db.update_user(username, new_password)
                    response = {"code": "0", "text": "Password changed successfully"}
                    self.send_msg(sock, dumps(response).encode())
                else:
                    response = {"code": "1", "text": "Wrong password"}
                    self.send_msg(sock, dumps(response).encode())
            elif method == 8:  # delete user
                username = self.sockets[sock]["username"]
                password = info["password"]
                if db.is_exist(username, password):
                    db.delete_user(username)
                    fb.delete_user(username)
                    response = {"code": "0", "text": "User deleted successfully"}
                    self.send_msg(sock, dumps(response).encode())
                    aes_key = self.sockets[sock]["aes-key"]
                    self.server.remove_user(sock)
                    self.server.add_unauthenticated_user(sock, aes_key)
                else:
                    response = {"code": "1", "text": "Wrong password"}
                    self.send_msg(sock, dumps(response).encode())
            else:
                response = {"code": "1", "text": "Method unsupported at this time"}
                self.send_msg(sock, dumps(response).encode())

    @property
    def load(self):
        with self.lock:
            return len(self.sockets)

    def send_msg(self, sock: socket, plaintext: bytes) -> None:
        if self.type == 0:
            aes_key = self.sockets[sock]
        else:
            aes_key = self.sockets[sock]["aes-key"]

        ciphertext = encryptions.encrypt_aes(plaintext, aes_key)
        length = len(ciphertext).to_bytes(2, byteorder="little")

        sock.sendall(length + ciphertext)

    def recv_msg(self, sock: socket) -> bytes:
        if self.type == 0:
            aes_key = self.sockets[sock]
        else:
            aes_key = self.sockets[sock]["aes-key"]

        length = int.from_bytes(sock.recv(2), byteorder="little")
        ciphertext = sock.recv(length)

        return encryptions.decrypt_aes(ciphertext, aes_key)  # plaintext

    def recv_file(self, sock: socket, filename: str) -> None:
        if self.type == 0:
            return  # can't use this function at this time

        aes_key = self.sockets[sock]["aes-key"]
        username = self.sockets[sock]["username"]

        writer = fb.write_file(username, filename)
        writer.__next__()

        length = int.from_bytes(sock.recv(2), byteorder="little")
        ciphertext = sock.recv(length)
        plaintext = encryptions.decrypt_aes(ciphertext, aes_key)

        while plaintext != b"":
            writer.send(plaintext)

            length = int.from_bytes(sock.recv(2), byteorder="little")
            ciphertext = sock.recv(length)
            plaintext = encryptions.decrypt_aes(ciphertext, aes_key)

    def send_file(self, sock: socket, filename: str) -> None:
        if self.type == 0:
            return  # can't use this function at this time

        aes_key = self.sockets[sock]["aes-key"]
        username = self.sockets[sock]["username"]

        for chunk in fb.read_file(username, filename):
            ciphertext = encryptions.encrypt_aes(chunk, aes_key)
            length = len(ciphertext).to_bytes(2, byteorder="little")
            sock.sendall(length + ciphertext)
        sock.send(bytes([0, 0]))
