class WXBizMsgCryptError(Exception):
    pass

# 常用错误码（够 MVP 用）
ValidateSignatureError = -40001
ParseXmlError = -40002
ComputeSignatureError = -40003
IllegalAesKeyError = -40004
ValidateCorpidError = -40005
EncryptAESError = -40006
DecryptAESError = -40007
IllegalBufferError = -40008
