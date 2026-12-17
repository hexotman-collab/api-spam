# ═══════════════════════════════════════════════════════════════
# MAGORLOGIN.py — STANDALONE (V5 — Pb2 package + bytes/str safe)
# ═══════════════════════════════════════════════════════════════

import random
import ssl
import time
import uuid
import json
import struct
from urllib.parse import urlparse

import aiohttp
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

# ═══════════════════════════════════════════════════════════════
# 🔌 استيراد Pb2 (مع fallback إن لم يوجد)
# ═══════════════════════════════════════════════════════════════
_HAS_PB2 = False
try:
    from Pb2 import MajoRLoGinrEs_pb2 as _major_res_pb2
    from Pb2 import PorTs_pb2 as _getlogindata_pb2
    _HAS_PB2 = True
    print("[INFO] Pb2 modules loaded successfully", flush=True)
except Exception as _e:
    print(f"[WARN] Pb2 not available: {_e} — using manual parser", flush=True)


# ═══════════════════════════════════════════════════════════════
# 🔑 ثوابت
# ═══════════════════════════════════════════════════════════════
OB_VERSION     = "OB56"
CLIENT_VERSION = "1.135.3"
AES_KEY = bytes([52, 62, 33, 63, 68, 77, 70, 42, 52, 85, 43, 58, 84, 36, 46, 52])
AES_IV  = bytes([116, 114, 117, 49, 42, 101, 78, 33, 116, 73, 67, 46, 98, 125, 106, 126])
LOGIN_URL = "https://loginbp.ppmainecoonghj.com"

FIELD_57      = '7428b253defc164018c604a1ebbfebdf'
FIELD_74      = '/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/lib/arm64'
FIELD_77      = '2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/base.apk'
FIELD_94      = 'KqsHT60SZJ2vbUIUIKXlL1vAhOPCowY+c96F3FQ1xVV6FLAULrqvG8rcurMU2tygUYH9ae+rcUYyH9rNoJ/pdHo7KP0='
FIELD_102_HEX = '42501612005d5e004a570f445e07160e4a6e0f020f5d0f7d5c0f7c0b535d6d0f0262'
FIELD_106     = 'https://dl.ak.freefiremobile.com/live/ABHotUpdates/|https://core-ak.freefiremobile.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685'
FIELD_107     = '1.108e74e66cea27d2'
FIELD_108_HEX = (
    '47475245010101007a020000cff8833a5bee5906e5491c638e6fa114a744e3e5e131eac82310a768847fb8358a817489c1945625a1344568c754ead36f88f25313b5749eecaaaa3a81f91d6bf2efab57aec61f459261933d46ac0835f156906845d2bf0a36bc2dcbfaecd52f398451f027a960103c56929296c279bb428a2fb877d51a453853da6dae08a5cf7177ff990b78adcf8e13e4ec37ba9d6573f3fcbb33f24c455cdf062fec3ff9c2f920dbec40bd27f1703dbf258c6a335cfcc6a1da0ea6d8f1398c3c30cb71664fda515b81ea574bd5e9d17e0f4893a1fcbc9ad0397476ae29c6181d6bdaaef5139dda6120f23ba15654edbbf9b656ad8892debe8e2ca14be60c59ef8e02af8521c3fc7b6ca72be69a0124992a6149ce372031053a0de911d0b69fdab5eb3111e7bca4214ec70c770dce025496730de0e0674e3a9574872596193b399aa4ac78a77ba91499bb9eddd50d5bb76b74ed9bb34ffddfad145caa8c627e09b1b9845c71a38bc4b8551d706a8bcb7906a1db46a8e28b93110e64aafe19c65fca22871b347a1bb1274ef34aa3dca5a13538039969970023565968470f021627f84062e8d6a86a527fd61e8bf0e5fe6a76a06bf338f4369ab0ebe1f1968d814ced7504ccc7fe6af86bb1eb3a2e243ededc38d72b41b414c398500d3132147b991c589cd1096b1d3d777c2cfae8076f044e1812cdfc645af4eeacaa57ebc8636ae5390c52b7206754ed5674b94cdf124878f56682cfc10b4c9c2695a74afb63a47b106ad76688cf936554d9dca3bcf20da3c5f52842dc7449c32c4323bb748753eb5839303c482e3b25471ab4f75c507354a478f1f0c6cab601d4e63653c5bc756dd5cd687d47b0825bda0b728faef36a9db60cd2e8e2dfe001a94fc5f7773117c13ca7d97ea3578ef3933ce6db8f5394665aebebd4ea34b7e009744519255da18e0e8c11cd3e54'
)


# ═══════════════════════════════════════════════════════════════
# 🖨️ Logger
# ═══════════════════════════════════════════════════════════════
def _log(level, msg):
    icons = {"INFO": "ℹ", "OK": "✔", "WARN": "⚠", "ERROR": "✘", "NET": "⇄"}
    icon = icons.get(level, "•")
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] {icon} {level:<5} | {msg}", flush=True)


# ═══════════════════════════════════════════════════════════════
# 🧬 Protobuf helpers (encoding)
# ═══════════════════════════════════════════════════════════════
def _pb_varint(n):
    if n < 0:
        n = (1 << 64) + n
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        if n: b |= 0x80
        out.append(b)
        if not n: break
    return bytes(out)


def _pb_tag(f, w):
    return _pb_varint((f << 3) | w)


def _pb_int_field(f, v):
    return _pb_tag(f, 0) + _pb_varint(int(v))


def _pb_str_field(f, v):
    if isinstance(v, str): d = v.encode('utf-8')
    elif isinstance(v, (bytes, bytearray)): d = bytes(v)
    else: d = str(v).encode('utf-8')
    return _pb_tag(f, 2) + _pb_varint(len(d)) + d


# ═══════════════════════════════════════════════════════════════
# 🔐 AES
# ═══════════════════════════════════════════════════════════════
async def aes_encrypt(payload, key, iv):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(payload, AES.block_size))


def EnC_PacKeT(HeX, K, V):
    return AES.new(K, AES.MODE_CBC, V).encrypt(pad(bytes.fromhex(HeX), 16)).hex()


# ═══════════════════════════════════════════════════════════════
# 📦 Manual protobuf parser (fallback)
# ═══════════════════════════════════════════════════════════════
def _read_varint(data, pos):
    result = 0; shift = 0
    while True:
        if pos >= len(data): raise ValueError("EOF")
        b = data[pos]; pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80): break
        shift += 7
        if shift > 64: raise ValueError("varint too long")
    return result, pos


def _parse_proto(data):
    result = {}
    pos = 0
    while pos < len(data):
        try:
            tag, pos = _read_varint(data, pos)
            field_num = tag >> 3
            wire_type = tag & 0x7
            if wire_type == 0:
                val, pos = _read_varint(data, pos)
                result[str(field_num)] = {'wire_type': 'varint', 'data': val}
            elif wire_type == 2:
                length, pos = _read_varint(data, pos)
                if pos + length > len(data): break
                chunk = data[pos:pos + length]; pos += length
                result[str(field_num)] = {'wire_type': 'string', 'data': chunk}
            elif wire_type == 5:
                if pos + 4 > len(data): break
                val = struct.unpack('<I', data[pos:pos + 4])[0]; pos += 4
                result[str(field_num)] = {'wire_type': 'varint', 'data': val}
            elif wire_type == 1:
                if pos + 8 > len(data): break
                val = struct.unpack('<Q', data[pos:pos + 8])[0]; pos += 8
                result[str(field_num)] = {'wire_type': 'varint', 'data': val}
            else:
                break
        except Exception:
            break
    return result


def DeCode_PackEt(input_hex):
    try:
        return json.dumps(_parse_proto(bytes.fromhex(input_hex)))
    except Exception:
        return None


# ═══════════════════════════════════════════════════════════════
# 🧾 Headers
# ═══════════════════════════════════════════════════════════════
def ga_sv():
    return str(int(time.time()))


Hr = {
    'User-Agent': "Dalvik/2.1.0 (Linux; U; Android 11; ASUS_Z01QD Build/PI)",
    'Connection': "Keep-Alive",
    'Accept-Encoding': "gzip",
    'Content-Type': "application/x-www-form-urlencoded",
    'Expect': "100-continue",
    'X-Unity-Version': "2018.4.11f1",
    'X-GA': "v1 1",
    'X-GA-SV': ga_sv(),
    'ReleaseVersion': OB_VERSION,
}


def refresh_headers(headers=None):
    target = Hr if headers is None else headers
    target['ReleaseVersion'] = OB_VERSION
    target['X-GA-SV'] = ga_sv()
    return target


# ═══════════════════════════════════════════════════════════════
# 🎭 UA
# ═══════════════════════════════════════════════════════════════
async def Ua():
    versions = ['4.0.18P6', '4.0.19P7', '4.0.20P1', '4.1.0P3', '4.1.5P2', '4.2.1P8', '4.2.3P1',
                '5.0.1B2', '5.0.2P4', '5.1.0P1', '5.2.0B1', '5.2.5P3', '5.3.0B1', '5.3.2P2',
                '5.4.0P1', '5.4.3B2', '5.5.0P1', '5.5.2P3']
    models = ['SM-A125F', 'SM-A225F', 'SM-A325M', 'SM-A515F', 'SM-A725F', 'SM-M215F', 'SM-M325FV',
              'Redmi 9A', 'Redmi 9C', 'POCO M3', 'POCO M4 Pro', 'RMX2185', 'RMX3085',
              'moto g(9) play', 'CPH2239', 'V2027', 'OnePlus Nord', 'ASUS_Z01QD']
    android_versions = ['9', '10', '11', '12', '13', '14']
    languages = ['en-US', 'es-MX', 'pt-BR', 'id-ID', 'ru-RU', 'hi-IN']
    countries = ['USA', 'MEX', 'BRA', 'IDN', 'RUS', 'IND']
    return (f"GarenaMSDK/{random.choice(versions)}"
            f"({random.choice(models)};Android {random.choice(android_versions)};"
            f"{random.choice(languages)};{random.choice(countries)};)")


def get_device_for_account(account_identifier: str) -> dict:
    return {
        "unique_device_id": f"Google|{str(uuid.uuid4())}",
        "client_ip": f"{random.randint(103,223)}.{random.randint(10,250)}.{random.randint(10,250)}.{random.randint(10,250)}",
    }


# ═══════════════════════════════════════════════════════════════
# 📦 Payload builders
# ═══════════════════════════════════════════════════════════════
async def build_majorlogin_payload(open_id, access_token, platform, client_version, device_info, gld=False):
    f = {
        3:  time.strftime('%Y-%m-%d %H:%M:%S'),
        4:  'free fire',
        5:  int(platform),
        7:  client_version,
        8:  'Android OS 9 / API-28 (PQ3A.190605.09022056/3793265)',
        9:  'Handheld', 10: 'Verizon', 11: 'WIFI',
        12: 1280, 13: 720, 14: '240',
        15: 'x86-64 SSE3 SSE4.1 SSE4.2 AVX | 2865 | 4',
        16: 7971, 17: 'Adreno (TM) 750', 18: 'OpenGL ES 3.1 v1',
        19: (device_info or {}).get('unique_device_id') or f'Google|{uuid.uuid4()}',
        20: (device_info or {}).get('client_ip') or '8.8.8.8',
        21: 'en', 22: open_id, 23: '4', 24: 'Handheld',
        25: 'Xiaomi 2210132C', 26: 'ME',
        29: access_token, 30: 1,
        41: 'Verizon', 42: 'WIFI',
        57: FIELD_57,
        60: 51606, 61: 48000, 62: 2519, 63: 726,
        64: 24030, 65: 28234, 66: 50282, 67: 51606,
        73: 2, 74: FIELD_74, 76: 1, 77: FIELD_77,
        78: 3, 79: 2, 81: '64',
        83: '2019121489', 85: 3, 86: 'OpenGLES2', 87: 4095, 88: 4,
        92: 7210, 93: 'android', 94: FIELD_94, 95: 21111207,
        96: '{"cur_rate":null,"support_etc2":false}',
        97: 1,
        99: '0' if gld else '4', 100: '4',
        102: bytes.fromhex(FIELD_102_HEX),
        104: 43321, 105: 1,
        106: FIELD_106, 107: FIELD_107,
        108: bytes.fromhex(FIELD_108_HEX),
    }
    if gld:
        f[90] = 'Cairo'; f[91] = 'C'; f[103] = 1

    p = bytearray()
    for field, value in f.items():
        if isinstance(value, int):
            p += _pb_int_field(field, value)
        else:
            p += _pb_str_field(field, value)
    return await aes_encrypt(bytes(p), AES_KEY, AES_IV)


async def build_getlogindata_payload(open_id, access_token, platform, client_version, device_info):
    return await build_majorlogin_payload(open_id, access_token, platform, client_version, device_info, gld=True)


# ═══════════════════════════════════════════════════════════════
# 🔓 Parsers
# ═══════════════════════════════════════════════════════════════
def _as_str(v):
    if isinstance(v, bytes):
        return v.decode('utf-8', 'ignore')
    if isinstance(v, str):
        return v
    if v is None:
        return None
    return str(v)


def _is_jwt(s):
    s = _as_str(s)
    if not s:
        return False
    return s.startswith('eyJ') and s.count('.') == 2 and len(s) > 100


def _find_jwt_in_proto(fields):
    candidates = []
    for key, val in fields.items():
        if not isinstance(val, dict):
            continue
        data = val.get('data')
        if _is_jwt(data):
            candidates.append((key, _as_str(data)))
    return candidates


def _extract_string_from_dict(d):
    if not isinstance(d, dict):
        return None
    if 'data' in d:
        val = d['data']
        if isinstance(val, str) and val.startswith('http'):
            return val
        if isinstance(val, bytes):
            try:
                s = val.decode('utf-8', 'ignore')
                if s.startswith('http'):
                    return s
            except Exception:
                pass
    for v in d.values():
        if isinstance(v, dict):
            r = _extract_string_from_dict(v)
            if r: return r
    return None


async def DecRypTMajoRLoGin(response):
    """
    ✅ Pb2 أولاً → fallback يدوي.
    الحقول الرسمية (MajorLoginRes):
      1=account_uid, 2=region, 8=token, 10=url, 21=timestamp, 22=key, 23=iv
    """
    if _HAS_PB2:
        try:
            for offset in range(min(150, len(response))):
                try:
                    msg = _major_res_pb2.MajorLoginRes()
                    msg.ParseFromString(response[offset:])
                    if msg.account_uid > 0 and msg.token:
                        _log("INFO", f"[Pb2] MajorLoginRes: uid={msg.account_uid}, "
                                     f"token_len={len(msg.token)}, url={msg.url!r}, "
                                     f"ts={msg.timestamp}")
                        key = bytes(msg.key) if msg.key else AES_KEY
                        iv  = bytes(msg.iv)  if msg.iv  else AES_IV
                        return {
                            'account_uid': msg.account_uid,
                            'token': msg.token,
                            'region': msg.region or None,
                            'url': msg.url or None,
                            'timestamp': msg.timestamp or int(time.time()),
                            'key': key,
                            'iv': iv,
                        }
                except Exception:
                    continue
            _log("WARN", "[Pb2] MajorLoginRes: no valid parse found — fallback")
        except Exception as e:
            _log("WARN", f"[Pb2] MajorLoginRes error: {e} — fallback")

    # fallback يدوي
    for offset in range(min(150, len(response))):
        try:
            fields = _parse_proto(response[offset:])
            uid = fields.get('1', {}).get('data')
            if not (uid and isinstance(uid, int) and uid > 0):
                continue
            jwt_candidates = _find_jwt_in_proto(fields)
            if not jwt_candidates:
                continue
            token_field, token_value = jwt_candidates[0]
            region = _as_str(fields.get('2', {}).get('data'))
            url_str = _as_str(fields.get('10', {}).get('data'))
            timestamp = fields.get('21', {}).get('data') or fields.get('7', {}).get('data')
            key_raw = fields.get('22', {}).get('data')
            iv_raw  = fields.get('23', {}).get('data')
            key = key_raw if isinstance(key_raw, bytes) and len(key_raw) == 16 else AES_KEY
            iv  = iv_raw  if isinstance(iv_raw,  bytes) and len(iv_raw)  == 16 else AES_IV
            _log("INFO", f"[manual] JWT in field {token_field}, len={len(token_value)}")
            return {
                'account_uid': uid,
                'token': token_value,
                'region': region,
                'url': url_str,
                'timestamp': timestamp,
                'key': key,
                'iv': iv,
            }
        except Exception:
            continue
    raise ValueError('MajorLogin response parse failed')


async def DecRypTLoGinDaTa(data):
    """
    ✅ Pb2 أولاً → fallback يدوي.
    الحقول الرسمية (GetLoginData):
      1=AccountUID, 3=Region, 4=AccountName, 14=Online_IP_Port,
      20=Clan_ID, 32=AccountIP_Port, 55=Clan_Compiled_Data
    """
    if _HAS_PB2:
        try:
            for offset in range(min(150, len(data))):
                try:
                    msg = _getlogindata_pb2.GetLoginData()
                    msg.ParseFromString(data[offset:])
                    online = _as_str(msg.Online_IP_Port)
                    if msg.AccountUID > 0 and online and ':' in online:
                        chat = _as_str(msg.AccountIP_Port) or online
                        _log("INFO", f"[Pb2] GetLoginData: online={online!r}, "
                                     f"chat={chat!r}, name={msg.AccountName!r}")
                        return {
                            'online': online,
                            'chat': chat,
                            'account_name': _as_str(msg.AccountName) or 'Unknown',
                            'clan_id': msg.Clan_ID,
                            'clan_data': _as_str(msg.Clan_Compiled_Data) or '',
                        }
                except Exception:
                    continue
            _log("WARN", "[Pb2] GetLoginData: no valid parse found — fallback")
        except Exception as e:
            _log("WARN", f"[Pb2] GetLoginData error: {e} — fallback")

    # fallback يدوي
    for offset in range(min(150, len(data))):
        try:
            fields = _parse_proto(data[offset:])
            online = _as_str(fields.get('14', {}).get('data'))
            chat   = _as_str(fields.get('32', {}).get('data'))
            if online and ':' in online:
                return {
                    'online': online,
                    'chat': chat or online,
                    'account_name': _as_str(fields.get('4', {}).get('data'))
                                    or _as_str(fields.get('1', {}).get('data'))
                                    or 'Unknown',
                    'clan_id':  fields.get('20', {}).get('data', 0),
                    'clan_data': _as_str(fields.get('55', {}).get('data')) or '',
                }
        except Exception:
            continue
    raise ValueError('GetLoginData response parse failed')


async def EncRypTMajoRLoGin(open_id, access_token, platform_id):
    device_info = get_device_for_account(open_id)
    return await build_majorlogin_payload(open_id, access_token, platform_id, CLIENT_VERSION, device_info)


async def EncRypTGetLoginData(open_id, access_token, platform_id):
    device_info = get_device_for_account(open_id)
    return await build_getlogindata_payload(open_id, access_token, platform_id, CLIENT_VERSION, device_info)


# ═══════════════════════════════════════════════════════════════
# 🌐 HTTP
# ═══════════════════════════════════════════════════════════════
async def GeNeRaTeAccEss(uid, password):
    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    headers = {
        "Host": "100067.connect.garena.com",
        "User-Agent": await Ua(),
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "close",
    }
    data = {
        "uid": uid, "password": password,
        "response_type": "token", "client_type": "2",
        "client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
        "client_id": "100067",
    }
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(url, headers=headers, data=data) as response:
                body_text = await response.text()
                print(f"[GeNeRaTeAccEss] status={response.status}", flush=True)
                print(f"[GeNeRaTeAccEss] body={body_text[:500]}", flush=True)
                if response.status != 200:
                    return (None, None)
                j = json.loads(body_text)
                return (j.get("open_id"), j.get("access_token"))
    except Exception as e:
        _log("ERROR", f"GeNeRaTeAccEss exception: {e}")
        return (None, None)


async def InspectToken(access_token):
    url = f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}"
    headers = {"Connection": "close", "Host": "100067.connect.garena.com",
               "User-Agent": "GarenaMSDK/4.0.19P4(G011A ;Android 9;en;US;)"}
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers) as response:
                if response.status != 200: return None
                data = await response.json()
                if 'error' in data: return None
                return int(data.get('platform', 2))
    except Exception:
        return None


async def MajorLogin(payload, retries=3):
    """✅ مع retry وتأخير — يتعامل مع 404 (rate limit)"""
    url = f"{LOGIN_URL}/MajorLogin"
    ssl_context = ssl.create_default_context()
    ssl_context.check_hostname = False
    ssl_context.verify_mode = ssl.CERT_NONE

    for attempt in range(1, retries + 1):
        headers = refresh_headers(dict(Hr))
        headers['Host'] = 'loginbp.ppmainecoonghj.com'
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(url, data=payload, headers=headers, ssl=ssl_context) as response:
                    body = await response.read()
                    print(f"[MajorLogin] attempt {attempt}/{retries} status={response.status}, len={len(body)}", flush=True)
                    if response.status == 200 and len(body) > 0:
                        return body
                    # 404/429 → انتظر وأعد المحاولة
                    if response.status in (404, 429, 502, 503):
                        if attempt < retries:
                            wait = 3 * attempt  # 3s, 6s, 9s
                            _log("WARN", f"MajorLogin {response.status} — waiting {wait}s before retry {attempt+1}/{retries}")
                            await asyncio.sleep(wait)
                            continue
                    return None
        except Exception as e:
            _log("ERROR", f"MajorLogin HTTP attempt {attempt}: {e}")
            if attempt < retries:
                await asyncio.sleep(3 * attempt)
                continue
            return None
    return None


async def GetLoginData(base_url, payload, token):
    if isinstance(base_url, dict):
        url_str = _extract_string_from_dict(base_url)
        base_url = url_str if url_str else "https://clientbp.ppmainecoonghj.com"
    elif not isinstance(base_url, str) or not base_url.startswith('http'):
        base_url = "https://clientbp.ppmainecoonghj.com"

    parsed = urlparse(base_url)
    host = parsed.netloc or "clientbp.ppmainecoonghj.com"

    url = f"{base_url.rstrip('/')}/GetLoginData"
    ssl_context = ssl.create_default_context()
    ssl_context.check_hostname = False
    ssl_context.verify_mode = ssl.CERT_NONE
    headers = refresh_headers(dict(Hr))
    headers['Authorization'] = f"Bearer {token}"
    headers['Host'] = host

    _log("INFO", f"GetLoginData -> {url} (Host={host})")
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(url, data=payload, headers=headers, ssl=ssl_context) as response:
                body = await response.read()
                print(f"[GetLoginData] status={response.status}, len={len(body)}", flush=True)
                if response.status == 200 and len(body) > 0:
                    return body
                try:
                    _log("WARN", f"GetLoginData body: {body[:300]!r}")
                except Exception:
                    pass
                return None
    except Exception as e:
        _log("ERROR", f"GetLoginData HTTP: {e}")
        return None


async def PingLogin():
    try:
        data = await aes_encrypt(b"", AES_KEY, AES_IV)
        headers = refresh_headers(dict(Hr))
        headers['Host'] = 'loginbp.ppmainecoonghj.com'
        headers['Authorization'] = 'Bearer'
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
        async with aiohttp.ClientSession() as session:
            await session.post(f"{LOGIN_URL}/Ping", data=data, headers=headers, ssl=ssl_context)
    except Exception:
        pass


# ═══════════════════════════════════════════════════════════════
# 🔐 xAuThSTarTuP
# ═══════════════════════════════════════════════════════════════
async def xAuThSTarTuP(TarGeT, token, timestamp, key, iv, chat=False):
    account_hex   = f"{int(TarGeT):016x}"
    timestamp_hex = f"{int(timestamp):08x}"
    encrypted_packet = EnC_PacKeT(token.encode().hex(), key, iv)
    encrypted_packet_length = f"{len(encrypted_packet) // 2:08x}"
    prefix = f"{random.randint(101, 149):02x}15"
    if chat:
        return f"{prefix}{account_hex}{timestamp_hex}{encrypted_packet_length}{encrypted_packet}"
    ts2 = int(time.time())
    return f"{prefix}{account_hex}{timestamp_hex}00000000{ts2:08x}{encrypted_packet_length}{encrypted_packet}"


# ═══════════════════════════════════════════════════════════════
# 🚀 do_login
# ═══════════════════════════════════════════════════════════════
async def do_login(uid, password, region_pref="ME"):
    _log("NET", "Fetching Access Token...")
    open_id, access_token = await GeNeRaTeAccEss(uid, password)
    if not open_id or not access_token:
        _log("ERROR", "Invalid UID/Password.")
        return None
    _log("OK", "Access Token OK")

    platform_id = await InspectToken(access_token) or 2
    _log("OK", f"Platform ID: {platform_id}")

    device_info = get_device_for_account(open_id)
    payload = await build_majorlogin_payload(open_id, access_token, platform_id, CLIENT_VERSION, device_info, gld=False)

    _log("NET", "Sending MajorLogin...")
    raw = await MajorLogin(payload)
    if not raw:
        _log("ERROR", "MajorLogin Failed.")
        return None

    major = await DecRypTMajoRLoGin(raw)
    _log("OK", f"Bot UID: {major['account_uid']}")

    server_url = major.get('url') or "https://clientbp.ppmainecoonghj.com"
    _log("INFO", f"server_url = {server_url!r}")
    _log("INFO", f"token len = {len(str(major.get('token') or ''))}")

    session_key = major.get('key') or AES_KEY
    session_iv  = major.get('iv')  or AES_IV
    _log("INFO", f"using key len={len(session_key)}, iv len={len(session_iv)}")

    gld_payload = await build_getlogindata_payload(open_id, access_token, platform_id, CLIENT_VERSION, device_info)

    _log("NET", "Sending GetLoginData...")
    gl_raw = await GetLoginData(server_url, gld_payload, major['token'])
    if not gl_raw:
        _log("ERROR", "GetLoginData Failed.")
        return None

    gl = await DecRypTLoGinDaTa(gl_raw)
    _log("OK", "GetLoginData OK")

    online_addr = gl['online']
    online_ip, online_port = online_addr.split(':', 1) if ':' in online_addr else ('0.0.0.0', '0')
    chat_addr = gl.get('chat') or online_addr
    chat_ip, chat_port = chat_addr.split(':', 1) if ':' in chat_addr else (online_ip, online_port)

    _log("OK", f"Online: {online_ip}:{online_port} | Chat: {chat_ip}:{chat_port}")

    return {
        "bot_uid":      str(major['account_uid']),
        "token":        major['token'],
        "region":       _as_str(major.get('region')) or region_pref,
        "key":          session_key,
        "iv":           session_iv,
        "timestamp":    major.get('timestamp') or int(time.time()),
        "online_ip":    online_ip,
        "online_port":  online_port,
        "chat_ip":      chat_ip,
        "chat_port":    chat_port,
        "account_name": gl.get('account_name') or "Unknown",
        "clan_id":      gl.get('clan_id') or 0,
        "clan_data":    gl.get('clan_data') or "",
        "server_url":   server_url,
    }