import base64
import hashlib
import struct
import time
import random
from Crypto.Cipher import AES
from lxml import etree
from ierror import (
    WXBizMsgCryptError,
    ValidateSignatureError,
    ParseXmlError,
    ComputeSignatureError,
    IllegalAesKeyError,
    ValidateCorpidError,
    DecryptAESError,
)

class PKCS7Encoder:
    block_size = 32

    def encode(self, text: bytes) -> bytes:
        amount_to_pad = self.block_size - (len(text) % self.block_size)
        if amount_to_pad == 0:
            amount_to_pad = self.block_size
        pad = bytes([amount_to_pad]) * amount_to_pad
        return text + pad

    def decode(self, decrypted: bytes) -> bytes:
        pad = decrypted[-1]
        if pad < 1 or pad > 32:
            return decrypted
        return decrypted[:-pad]

class WXBizMsgCrypt:
    def __init__(self, token: str, encoding_aes_key: str, corp_id: str):
        self.token = token
        self.corp_id = corp_id

        if len(encoding_aes_key) != 43:
            raise WXBizMsgCryptError(IllegalAesKeyError)

        self.key = base64.b64decode(encoding_aes_key + "=")
        self.iv = self.key[:16]
        self.pkcs7 = PKCS7Encoder()

    @staticmethod
    def _sha1(token: str, timestamp: str, nonce: str, encrypt: str) -> str:
        sort_list = [token, timestamp, nonce, encrypt]
        sort_list.sort()
        sha = hashlib.sha1()
        sha.update("".join(sort_list).encode("utf-8"))
        return sha.hexdigest()

    def verify_url(self, msg_signature: str, timestamp: str, nonce: str, echostr: str) -> str:
        signature = self._sha1(self.token, timestamp, nonce, echostr)
        if signature != msg_signature:
            raise WXBizMsgCryptError(ValidateSignatureError)

        plaintext = self._decrypt(echostr)
        return plaintext.decode("utf-8")

    def decrypt_msg(self, msg_signature: str, timestamp: str, nonce: str, post_data: str) -> str:
        encrypt = self._extract_encrypt(post_data)
        signature = self._sha1(self.token, timestamp, nonce, encrypt)
        if signature != msg_signature:
            raise WXBizMsgCryptError(ValidateSignatureError)

        plaintext = self._decrypt(encrypt)
        return plaintext.decode("utf-8")

    def _extract_encrypt(self, xml_text: str) -> str:
        try:
            xml = etree.fromstring(xml_text.encode("utf-8"))
            encrypt = xml.find("Encrypt").text
            if not encrypt:
                raise WXBizMsgCryptError(ParseXmlError)
            return encrypt
        except Exception as e:
            raise WXBizMsgCryptError(ParseXmlError) from e

    def _decrypt(self, encrypt: str) -> bytes:
        try:
            cipher = AES.new(self.key, AES.MODE_CBC, self.iv)
            decrypted = cipher.decrypt(base64.b64decode(encrypt))
            decrypted = self.pkcs7.decode(decrypted)

            # 格式: 16字节随机 + 4字节网络序长度 + msg + corp_id
            content = decrypted[16:]
            msg_len = struct.unpack("!I", content[:4])[0]
            msg = content[4 : 4 + msg_len]
            from_corp = content[4 + msg_len :].decode("utf-8")

            if from_corp != self.corp_id:
                raise WXBizMsgCryptError(ValidateCorpidError)

            return msg
        except WXBizMsgCryptError:
            raise
        except Exception as e:
            raise WXBizMsgCryptError(DecryptAESError) from e
