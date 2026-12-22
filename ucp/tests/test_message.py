import unittest
import uuid

from ucp.message import MAX_TEXT_BYTES, ChatMessage, decode_message, encode_message

TOKEN = uuid.UUID('00112233-4455-6677-8899-aabbccddeeff')


class MessageTests(unittest.TestCase):
    def test_same_bytes_as_the_desktop_app(self):
        raw = bytes.fromhex('00112233445566778899aabbccddeeff00000102d8b3d984d8a7d985')
        message = ChatMessage(TOKEN, 258, 'سلام')
        self.assertEqual(encode_message(message), raw)
        self.assertEqual(decode_message(raw), message)

    def test_limits(self):
        self.assertEqual(MAX_TEXT_BYTES, 1120)
        encode_message(ChatMessage(TOKEN, 1, 'a' * MAX_TEXT_BYTES))
        with self.assertRaises(ValueError):
            encode_message(ChatMessage(TOKEN, 1, 'a' * (MAX_TEXT_BYTES + 1)))
        for bad in (b'', b'x' * 19, b'x' * 20 + b'\xff'):
            with self.assertRaises(ValueError):
                decode_message(bad)
