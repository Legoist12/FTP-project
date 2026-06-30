import sqlite3
import bcrypt


database = "users.db"
table = "users"


def create_table() -> None:
    with sqlite3.connect(database) as conn:
        cursor = conn.cursor()

        command = (f"CREATE TABLE IF NOT EXISTS {table} "
                   f"(username VARCHAR(20) PRIMARY KEY CHECK(LENGTH(username) <= 20),"
                   f" password BINARY(60) NOT NULL CHECK(LENGTH(password) == 60));")
        cursor.execute(command)

        conn.commit()


def add_user(username: str, password: str) -> None:
    with sqlite3.connect(database) as conn:
        cursor = conn.cursor()

        command = f"INSERT INTO {table} VALUES (?, ?)"
        cursor.execute(command, (username, hash_password(password)))

        conn.commit()


def hash_password(password: str) -> bytes:
    bytes_password = password.encode("utf-8")

    salt = bcrypt.gensalt()

    return bcrypt.hashpw(bytes_password, salt)


def is_exist(username: str, password: str) -> bool:
    with sqlite3.connect(database) as conn:
        cursor = conn.cursor()

        command = f"SELECT password FROM {table} WHERE username = ?"
        cursor.execute(command, (username, ))

        result = cursor.fetchone()
        if result is None:
            return False
        return bcrypt.checkpw(password.encode("utf-8"), result[0])


def is_user_exist(username: str) -> bool:
    with sqlite3.connect(database) as conn:
        cursor = conn.cursor()

        command = f"SELECT password FROM {table} WHERE username = ?"
        cursor.execute(command, (username, ))

        result = cursor.fetchone()
        return result is not None


def update_user(username: str, new_password: str):
    with sqlite3.connect(database) as conn:
        cursor = conn.cursor()

        command = f"UPDATE {table} SET password = {hash_password(new_password)} WHERE username = ?"
        cursor.execute(command, (username, ))

        conn.commit()


def delete_user(username: str) -> None:
    with sqlite3.connect(database) as conn:
        cursor = conn.cursor()

        command = f"DELETE FROM {table} WHERE username = ?"
        cursor.execute(command, (username, ))

        conn.commit()


def fetch_users(specifier) -> list[tuple]:
    with sqlite3.connect(database) as conn:
        cursor = conn.cursor()

        command = f"SELECT {specifier} FROM {table}"
        cursor.execute(command)
        return cursor.fetchall()