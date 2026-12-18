"""Nightly backup: copies the order database dump to the backup host over SSH."""

import paramiko


def upload(path: str) -> None:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect("backup.internal", username="orders")
    sftp = client.open_sftp()
    sftp.put(path, f"/backups/{path}")
    client.close()


if __name__ == "__main__":
    upload("orders.sql.gz")
