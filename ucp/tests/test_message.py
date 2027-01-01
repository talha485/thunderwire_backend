import unittest
import uuid

from ucp.message import MAX_TEXT_BYTES, ChatMessage, decode_message, encode_message

TOKEN = uuid.UUID('00112233-4455-6677-8899-aabbccddeeff')


class MessageTests(unittest.TestCase):
    def test_same_bytes_as_the_desktop_app(self):
        head = '00112233445566778899aabbccddeeff'
        reply = uuid.UUID('cd' * 16)
        for message, rest in (
                (ChatMessage(TOKEN, 258, 'سلام'), '00' '00000102' '00' + '00' * 16 + 'd8b3d984d8a7d985'),
                (ChatMessage(TOKEN, 3, 'a', is_group=True, reply_to=reply), '01' '00000003' '00' + 'cd' * 16 + '61'),
                (ChatMessage(TOKEN, 258, file_id=uuid.UUID('ab' * 16)), '00' '00000102' '01' + '00' * 16 + 'ab' * 16)):
            self.assertEqual(encode_message(message).hex(), head + rest)
            self.assertEqual(decode_message(bytes.fromhex(head + rest)), message)

    def test_limits(self):
        self.assertEqual(MAX_TEXT_BYTES, 1102)
        encode_message(ChatMessage(TOKEN, 1, 'a' * MAX_TEXT_BYTES))
        with self.assertRaises(ValueError):
            encode_message(ChatMessage(TOKEN, 1, 'a' * (MAX_TEXT_BYTES + 1)))
        zeros = bytes(16)
        for bad in (b'', bytes(37), bytes(38) + b'\xff',  # text that is not UTF-8
                    zeros + b'\2' + bytes(21), zeros + b'\0\0\0\0\1\2' + zeros,  # unknown chat type, unknown kind
                    zeros + b'\0\0\0\0\1\1' + zeros + b'short'):  # a file id must be 16 bytes
            with self.assertRaises(ValueError):
                decode_message(bad)
