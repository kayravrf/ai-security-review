# TEST ONLY - Intentionally vulnerable examples.
# Do not use this code in production.

import sqlite3
import subprocess


def get_user(username):
    connection = sqlite3.connect(":memory:")
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    return connection.execute(query).fetchall()


def run_command(user_input):
    subprocess.run(
        "echo " + user_input,
        shell=True
    )
