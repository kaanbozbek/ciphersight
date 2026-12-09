import hashlib


def test_vector():
    assert hashlib.md5(b"abc").hexdigest()
