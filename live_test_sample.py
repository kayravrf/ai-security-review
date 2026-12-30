# Canli test dosyasi: bilerek guvensiz, parola SAHTE. main'e birlestirmeyin.
import os
import sqlite3

db_password = "n0nSC3AktpRT6L2NPo1Dc0erQMNDGfXC"


def find_user(conn: sqlite3.Connection, name: str):
    return conn.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()


def ping(host: str) -> int:
    return os.system("ping -c 1 " + host)
