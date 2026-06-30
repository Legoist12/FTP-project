from socket import socket, AF_INET, SOCK_STREAM
from threading import Thread, Lock
from yaml import safe_load

import filebase as fb
import database as db
import encryptions
from worker import Worker


server_config = safe_load(open("config.yaml", "r"))["socket"]


class Server:

    def __init__(self):
        self.lock = Lock()
        self.running = False
        self.running_thread = None
        self.auth = None
        self.workers = None
        self.sockets = None

    def start(self):
        with self.lock:
            if not self.running:
                self.running = True
                self.running_thread = Thread(target=self.run, daemon=True)
                self.running_thread.start()

    def stop(self):
        with self.lock:
            if self.running:
                self.running = False

            self.running_thread.join()

            with self.lock:
                self.running_thread = None
                self.auth = None
                self.workers = None
                self.sockets = None

    def stop_all_threads(self):
        for thread in self.auth:
            thread.running = False
        for thread in self.workers:
            thread.running = False

        for thread in self.auth:
            thread.join()
        for thread in self.workers:
            thread.join()

    def run(self):
        with self.lock:
            self.setup()

        server_socket = socket(AF_INET, SOCK_STREAM)
        server_socket.bind((server_config["ip"], server_config["port"]))
        server_socket.listen()
        server_socket.settimeout(5.0)

        while self.running:
            s, a = server_socket.accept()
            aes_key = Server.exchange_keys(s)
            if aes_key:
                with self.lock:
                    self.add_unauthenticated_user(s, aes_key)

        server_socket.close()

    def add_unauthenticated_user(self, sock, aes_key):
        if aes_key:
            with self.lock:
                thread = min(self.auth, key=lambda a: a.load)
                self.sockets["unsigned"][sock] = {"aes-key": aes_key, "thread-id": thread.id}

    def add_authenticated_user(self, sock, username):
        with self.lock:
            info = self.sockets["unsigned"].pop(sock, None)
        if info:
            with self.lock:
                self.get_thread(info["thread-id"]).remove_user()
                aes_key = info["aes-key"]
                thread = min(self.workers, key=lambda w: w.load)
                thread.add_user(sock, username, aes_key)
                self.sockets["signed"][sock] = {"username": username, "aes_key": aes_key, "thread-id": thread.id}

    def remove_user(self, sock):
        with self.lock:
            info = self.get_user_info(sock)
        if not info:
            return

        thread_id = info["thread-id"]
        with self.lock:
            thread = self.get_thread(thread_id)

        thread.remove_user(sock)
        if thread_id % 10 == 0:
            with self.lock:
                self.sockets["unsigned"].pop(sock)
        elif thread_id % 10 == 1:
            with self.lock:
                self.sockets["unsigned"].pop(sock)

    def get_user_info(self, sock: socket) -> dict | None:
        with self.lock:
            if sock in self.sockets["unsigned"].keys():
                return self.sockets["unsigned"][sock]
            elif sock in self.sockets["signed"].keys():
                return self.sockets["signed"][sock]
            else:
                return None

    @staticmethod
    def exchange_keys(sock) -> bytes:
        serialized_client_public_key = sock.recv(encryptions.rsa_config["key-size"] / 8)
        rsa_client_public_key = encryptions.deserialize_public_key(serialized_client_public_key)

        aes_key = encryptions.generate_aes_key()
        rsa_server_private_key = encryptions.generate_private_key()
        rsa_server_public_key = rsa_server_private_key.public_key()

        encrypted_aes_key = encryptions.encrypt_rsa(aes_key, rsa_client_public_key)
        signature = encryptions.sign_rsa(encrypted_aes_key, rsa_server_private_key)

        serialized_server_public_key = encryptions.serialize_public_key(rsa_server_public_key)

        sock.sendall(serialized_server_public_key)
        sock.sendall(encrypted_aes_key)
        sock.sendall(signature)

        feedback = sock.recv(1)
        if feedback == bytes([0]):
            sock.close()
            return b""

        return aes_key

    def get_thread(self, thread_id):
        with self.lock:
            if thread_id % 10 == 0:
                return self.auth[thread_id / 10]
            return self.workers[thread_id / 10]

    def setup(self):
        db.create_table()
        users = [user[0] for user in db.fetch_users("username")]
        fb.create_root_directory(users)

        with self.lock:
            self.sockets = {"signed": {}, "unsigned": {}}
            # thread type is least significant digit of thread id
            self.workers = [Worker(1, i * 10 + 1, self) for i in range(server_config["worker-threads"])]
            self.auth = [Worker(0, i * 10, self) for i in range(server_config["auth-threads"])]
