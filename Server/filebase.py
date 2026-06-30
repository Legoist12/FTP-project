import os
from shutil import rmtree
from yaml import safe_load


config = safe_load(open("config.yaml", "r"))
CHUNK_SIZE = config["socket"]["chunk-size"]
del config

ROOT = "user files"


def create_root_directory(usernames: list[str]):
    os.makedirs(ROOT, exist_ok=True)
    for username in usernames:
        try:
            os.mkdir(os.path.join(ROOT, username))
        except FileExistsError:
            pass


def add_user(username: str):
    try:
        os.mkdir(os.path.join(ROOT, username))
    except FileExistsError:
        pass


def delete_user(username: str):
    rmtree(os.path.join(ROOT, username))


def read_file(username: str, filename: str):
    with open(os.path.join(ROOT, username, filename), "rb") as f:
        data = f.read(CHUNK_SIZE)
        while data != b"":
            yield data
            data = f.read(CHUNK_SIZE)


def write_file(username: str, filename: str):
    with open(os.path.join(ROOT, username, filename), "wb") as f:
        data: bytes = yield
        while data != b"":
            f.write(data)
            data: bytes = yield

def delete_file(username: str, filename: str):
    os.remove(os.path.join(ROOT, username, filename))


def is_file_exist(username, filename):
    return os.path.exists(os.path.join(ROOT, username, filename))


def list_files(username: str):
    return [f for f in os.listdir(os.path.join(ROOT, username)) if os.path.isfile(os.path.join(ROOT, username, f))]
