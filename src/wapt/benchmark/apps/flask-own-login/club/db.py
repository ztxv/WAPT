from sqlite3 import Connection, Row, connect


class Database:
    def __init__(self, path: str):
        self.path = path
        with self.open() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS members (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS books (id INTEGER PRIMARY KEY, title TEXT NOT NULL, added_by INTEGER NOT NULL);
            """)

    def open(self) -> Connection:
        connection = connect(self.path)
        connection.row_factory = Row
        return connection

    def one(self, sql: str, *values):
        with self.open() as connection:
            return connection.execute(sql, values).fetchone()

    def all(self, sql: str, *values):
        with self.open() as connection:
            return connection.execute(sql, values).fetchall()

    def change(self, sql: str, *values) -> int:
        with self.open() as connection:
            return connection.execute(sql, values).lastrowid
