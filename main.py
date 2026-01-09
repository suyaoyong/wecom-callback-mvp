import os
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse

from WXBizMsgCrypt import WXBizMsgCrypt
from ierror import WXBizMsgCryptError

TOKEN = os.getenv("WECOM_TOKEN", "")
AESKEY = os.getenv("WECOM_AESKEY", "")
CORP_ID = os.getenv("WECOM_CORP_ID", "")

app = FastAPI()
crypt = WXBizMsgCrypt(TOKEN, AESKEY, CORP_ID)

@app.get("/", response_class=PlainTextResponse)
def home():
    return "ok"

@app.get("/wecom/callback", response_class=PlainTextResponse)
async def wecom_verify(msg_signature: str, timestamp: str, nonce: str, echostr: str):
    try:
        echo_plain = crypt.verify_url(msg_signature, timestamp, nonce, echostr)
        return echo_plain  # 必须原样返回“解密后的明文”
    except WXBizMsgCryptError as e:
        return PlainTextResponse(f"verify failed: {e}", status_code=400)

@app.post("/wecom/callback", response_class=PlainTextResponse)
async def wecom_receive(request: Request, msg_signature: str, timestamp: str, nonce: str):
    body = (await request.body()).decode("utf-8", errors="ignore")
    try:
        plain_xml = crypt.decrypt_msg(msg_signature, timestamp, nonce, body)
        print("\n===== WECom Plain XML =====\n", plain_xml, "\n==========================\n")
        return "success"
    except WXBizMsgCryptError as e:
        return PlainTextResponse(f"decrypt failed: {e}", status_code=400)
