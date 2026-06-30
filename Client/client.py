from socket import socket, AF_INET, SOCK_STREAM
import encryptions
from yaml import safe_load
from re import fullmatch
from json import loads, dumps
from os.path import isfile, isdir, join, abspath, sep, dirname


config = safe_load(open("config.yaml", "r"))
client_config = config["socket"]
del config

ROOT = client_config["root"]
if not ROOT or not isdir(abspath(ROOT)):
    ROOT = join(dirname(abspath(__file__)), "files")


class Client:

    methods = {
        "set file": "Usage: set file <FILEPATH>",
               "get file": "Usage: get file <FILENAME>",
               "delete file": "Usage: delete file <FILENAME>",
               "list files": "Usage: list files",
               "change password": "Usage: change password <OLD_PASSWORD> <NEW_PASSWORD>",
               "delete user": "Usage: delete user <PASSWORD>"
    }

    def __init__(self):
        self.running = True
        self.sock = None
        self.run()

    def run(self):
        if not self.running:
            return

        self.sock = socket(AF_INET, SOCK_STREAM)
        self.sock.connect((client_config["ip"], client_config["port"]))
        aes_key = self.exchange_keys()
        if not aes_key:
            self.sock.close()
            self.sock = None
            self.running = False
            return

        if not self.authenticate(aes_key):
            self.stop(aes_key)
            return

        while self.running:
            user_input = input("Enter request: (q to quit)")
            parsed_input, method = Client.parse_user_input(user_input)
            if parsed_input:
                self.handle(parsed_input, method, aes_key)
            else:
                print("Error")
        try:
            self.sock.close()
        except Exception:
            pass

    def stop(self, aes_key):
        if self.running:
            self.send_msg(bytes([0b1000]) + dumps({}).encode(), aes_key)
            self.sock.close()
            self.sock = None
            self.running = False

    def restart(self):
        self.__init__()

    @staticmethod
    def parse_user_input(user_input: str) -> tuple[dict, int] | None:
        if user_input.lower() == "q":
            return {}, 0b1000
        method = Client.check_method(user_input)
        if method in [-1, 0, 1]:  # unknown or unsupported methods
            return None

        arguments =  Client.check_arguments(user_input, method)
        if not arguments:
            return None
        return arguments, method

    @staticmethod
    def check_method(user_input: str) -> int:
        for i, method in enumerate(Client.methods.keys()):
            if user_input.startswith(method):
                return i + 2
        return -1

    @staticmethod
    def check_arguments(user_input: str, method: int) -> dict | None:
        user_input = user_input[len(list(Client.methods.keys())[method]) + 1:]

        arguments = user_input.split(" ")
        if method == 2:
            if len(arguments) != 1:
                return None
            if not Client.validate_file(arguments[0]):
                return None
            return {"filename": arguments[0]}
        elif method == 3:
            if len(arguments) != 1:
                return None
            if not Client.validate_filename(arguments[0]):
                return None
            return {"filename": arguments[0]}
        elif method == 4:
            if len(arguments) != 1:
                return  None
            if not Client.validate_filename(arguments[0]):
                return  None
            return {"filename": arguments[0]}
        elif method == 5:
            if len(arguments) != 0:
                return None
            return dict()
        elif method == 6:
            if len(arguments) != 2:
                return None
            if not fullmatch(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9\s])(?!.*\s).{12,}$", arguments[1]):
                return None
            return {"old-password": arguments[0], "new-password": arguments[1]}
        elif method == 7:
            if len(arguments) != 1:
                return None
            return {"password": arguments[0]}

        return None

    @staticmethod
    def validate_file(filename):
        return isfile(abspath(filename))

    @staticmethod
    def validate_filename(filename: str):
        return sep not in filename

    def handle(self, parsed_input: dict, method: int, aes_key: bytes) -> bool:
        if method == 2:  # set file
            filepath = parsed_input["filename"]
            parsed_input["filename"] = parsed_input["filename"].split(sep)[-1]
            self.send_msg(bytes([method]) + dumps(parsed_input).encode(), aes_key)
            self.send_file(aes_key, filepath)
            response = loads(self.recv_msg(aes_key))
            print(response["text"])
        elif method == 3:  # get file
            self.send_msg(bytes([method]) + dumps(parsed_input).encode(), aes_key)
            self.recv_file(aes_key, join(ROOT, parsed_input["filename"]))
            response = loads(self.recv_msg(aes_key))
            print(response["text"])
        elif method in [4, 5, 6]:  # delete file, list files, change password
            self.send_msg(bytes([method]) + dumps(parsed_input).encode(), aes_key)
            response = loads(self.recv_msg(aes_key))
            print(response["text"])
        elif method == 7:  # delete user
            self.send_msg(bytes([method]) + dumps(parsed_input).encode(), aes_key)
            response = loads(self.recv_msg(aes_key))
            print(response["text"])
            if response["code"] == "0":
                if not self.authenticate(aes_key):
                    return False
                return True
        else:  # quit
            self.stop(aes_key)

        return True

    def authenticate(self, aes_key: bytes):
        if not self.running:
            return None

        method = input("Sign in(S)/Log in(L)/Quit(Q)?: ").upper()
        while method not in ["S", "L", "Q"]:
            print("Unsupported method")
            method = input("Sign in(S)/Log in(L)/Quit(Q)?: ").upper()

        if method == "Q":
            return False

        message = self.create_authentication_request(method)
        self.send_msg(message, aes_key)
        response = loads(self.recv_msg(aes_key))

        while response["code"] == "1":
            print(response["text"])

            message = self.create_authentication_request(method)
            self.send_msg(message, aes_key)
            response = loads(self.recv_msg(aes_key))

        return True

    def create_authentication_request(self, method):
        if not self.running:
            return None

        username, password = self.input_info()
        arguments = {"username": username, "password": password}
        return bytes([0 if method == "S" else 1]) + dumps(arguments).encode()

    def input_info(self) -> tuple[str, str]:
        if not self.running:
            return None

        username = input("Enter username: ")
        while fullmatch(r"^\S{3,20}$", username):
            print("Your username must be 3–20 characters long, with no spaces allowed\n"
                  "(letters, numbers, and special characters are all fine).\n")
            username = input("Enter username: ")

        password = input("Enter password: ")
        while fullmatch(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9\s])(?!.*\s).{12,}$", password):
            print("Your password must be at least 12 characters long and include uppercase and lowercase letters,\n"
                  "a number, and a special character, with no spaces allowed.\n")
            password = input("Enter password: ")

        return username, password

    def exchange_keys(self) -> bytes:
        if not self.running:
            return b""

        rsa_client_private_key = encryptions.generate_private_key()
        rsa_client_public_key = rsa_client_private_key.public_key()

        serialized_client_public_key = encryptions.serialize_public_key(rsa_client_public_key)
        self.sock.sendall(serialized_client_public_key)

        serialized_server_public_key = self.sock.recv(encryptions.rsa_config["key-size"] / 8)
        rsa_server_public_key = encryptions.deserialize_public_key(serialized_server_public_key)

        encrypted_aes_key = self.sock.recv(encryptions.aes_config["key-length"])
        signature = self.sock.recv(encryptions.rsa_config["key-size"] / 8)

        if not encryptions.verify_rsa(signature, encrypted_aes_key, rsa_server_public_key):
            self.sock.send(bytes([0]))
            self.sock.close()
            return b""

        self.sock.send(bytes([1]))
        return encryptions.decrypt_rsa(encrypted_aes_key, rsa_client_private_key)

    def send_msg(self, plaintext: bytes, aes_key: bytes):
        if not self.running:
            return

        ciphertext = encryptions.encrypt_aes(plaintext, aes_key)
        length = len(ciphertext).to_bytes(2, byteorder="little")

        self.sock.sendall(length + ciphertext)

    def recv_msg(self, aes_key: bytes) -> bytes:
        if not self.running:
            return b""

        length = int.from_bytes(self.sock.recv(2), byteorder="little")
        ciphertext = self.sock.recv(length)

        return encryptions.decrypt_aes(ciphertext, aes_key)

    def send_file(self, aes_key: bytes, filepath: str) -> None:
        if not self.running:
            return

        for chunk in Client.read_file(filepath):
            ciphertext = encryptions.encrypt_aes(chunk, aes_key)
            length = len(ciphertext).to_bytes(2, byteorder="little")
            self.sock.sendall(length + ciphertext)
        self.sock.send(bytes([0, 0]))

    @staticmethod
    def read_file(filepath):
        with open(filepath, "rb") as f:
            data = f.read(client_config["chunk-size"])
            while data != b"":
                yield data
                data = f.read(client_config["chunk-size"])

    def recv_file(self, aes_key: bytes, filepath: str):
        if not self.running:
            return

        with open(filepath, "wb") as write_file:
            length = int.from_bytes(self.sock.recv(2), byteorder="little")
            ciphertext = self.sock.recv(length)
            plaintext = encryptions.decrypt_aes(ciphertext, aes_key)

            while plaintext != b"":
                write_file.write(plaintext)
                length = int.from_bytes(self.sock.recv(2), byteorder="little")
                ciphertext = self.sock.recv(length)
                plaintext = encryptions.decrypt_aes(ciphertext, aes_key)
