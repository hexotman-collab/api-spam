# ═══════════════════════════════════════════════════════════════
# main.py — xAyOuB SpaM API (Railway) — Multi-Account
# ═══════════════════════════════════════════════════════════════
import os, time, random, socket, threading, asyncio
from Crypto.Util.Padding import pad
from Crypto.Cipher import AES
from flask import Flask, jsonify, request
from flask_cors import CORS

import MAGORLOGIN as login_engine

app = Flask(__name__)
CORS(app)

# ═══════════════════════════════════════════════════════════════
# الحسابات (15 حساب)
# ═══════════════════════════════════════════════════════════════
ACCOUNTS = [
    {"uid": "8581819126", "password": "284D196A953E0D979CF8C9967F3A6A86E93C4771339C3D70B062EDDF70C03CF2"},
    {"uid": "8581819128", "password": "F9B747E302F8E6B2C5ADFFD6A9306C583377E4427EA08DD022C63FC6288600BF"},
    {"uid": "8581819133", "password": "04388B1B270B424A14AD7FCB96BA9491DBBA42CE76947BB9CD3B2F07874E9155"},
    {"uid": "8581819136", "password": "1BCAA799C16AF6DAF028CDD1655B2ECAA7F97AB098E810D6AB8FD1D0470CE59A"},
]

logged_accounts = {}
states = {}
lock = threading.Lock()
spam_running = False
current_target = None
started = False


def xBunnEr():
    return random.choice([902000003, 902000306, 902027027, 901000029, 901000030, 901000031])

def EnV_VaRiAnT(n):
    d = []
    while True:
        b = n & 0x7F; n >>= 7
        if n: b |= 0x80
        d.append(b)
        if not n: break
    return bytes(d)


def CrEaTe_VarianT(field_number, value):
    return EnV_VaRiAnT((field_number << 3) | 0) + EnV_VaRiAnT(value)


def CrEaTe_LenGTh(field_number, value):
    encoded_value = value.encode() if isinstance(value, str) else value
    return EnV_VaRiAnT((field_number << 3) | 2) + EnV_VaRiAnT(len(encoded_value)) + encoded_value

def CrEaTe_ProTo(fields):
    packet = bytearray()
    for field, value in fields.items():
        if isinstance(value, dict):
            packet.extend(CrEaTe_LenGTh(field, CrEaTe_ProTo(value)))
        elif isinstance(value, int):
            packet.extend(CrEaTe_VarianT(field, value))
        elif isinstance(value, (str, bytes)):
            packet.extend(CrEaTe_LenGTh(field, value))
    return packet


def EnC_PacKeT(HeX, K, V):
    return AES.new(K, AES.MODE_CBC, V).encrypt(pad(bytes.fromhex(HeX), 16)).hex()


def DecodE_HeX(H):
    F = str(hex(H))[2:]
    return "0" + F if len(F) == 1 else F

def GeneRaTePk(Pk, N, K, V):
    PkEnc = EnC_PacKeT(Pk, K, V)
    _ = DecodE_HeX(int(len(PkEnc) // 2))
    if len(_) == 2:   HeadEr = N + "000000"
    elif len(_) == 3: HeadEr = N + "00000"
    elif len(_) == 4: HeadEr = N + "0000"
    elif len(_) == 5: HeadEr = N + "000"
    else:             HeadEr = N + "00000"
    return bytes.fromhex(HeadEr + _ + PkEnc)

def SPamSqForSpm(Uid, K, V):
    same_value = random.choice([4096, 16384, 8192])
    fields = {
        1: 33,
        2: {
            1: int(Uid), 2: "ME", 3: 1, 4: 1,
            5: bytes([1, 7, 9, 10, 11, 18, 25, 26, 32]),
            6: "iG:[C][B][FF0000] @KiraDevX",
            7: 330, 8: 1000, 10: "ME",
            11: bytes([49, 97, 99, 52, 98, 56, 48, 101, 99, 102, 48, 52, 55, 56,
                       97, 52, 52, 50, 48, 51, 98, 102, 56, 102, 97, 99, 54, 49,
                       50, 48, 102, 53]),
            12: 1, 13: int(Uid),
            14: {1: 2203434355, 2: 8, 3: "\u0010\u0015\b\n\u000b\u0013\f\u000f\u0011\u0004\u0007\u0002\u0003\r\u000e\u0012\u0001\u0005\u0006"},
            16: 1, 17: 1, 18: 312, 19: 46, 23: bytes([16, 1, 24, 1]),
            24: xBunnEr(), 26: "", 28: "",
            31: {1: 1, 2: same_value}, 32: same_value,
            34: {1: int(Uid), 2: 8, 3: bytes([15, 6, 21, 8, 10, 11, 19, 12, 17, 4, 14, 20, 7, 2, 1, 5, 16, 3, 13, 18])}
        },
        10: "en", 13: {2: 1, 3: 1}
    }
    return GeneRaTePk(str(CrEaTe_ProTo(fields).hex()), '0515', K, V)


def BuildAuthToken(uid, jwt_str, ts, key, iv, mode="online"):
    account_hex   = f"{int(uid):016x}"
    timestamp_hex = f"{int(ts):08x}"
    enc = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(jwt_str.encode(), 16)).hex()
    ln  = f"{len(enc) // 2:08x}"
    prefix = f"{random.randint(101, 149):02x}15"
    if mode == "chat":
        return f"{prefix}{account_hex}{timestamp_hex}{ln}{enc}"
    ts2 = int(time.time())
    return f"{prefix}{account_hex}{timestamp_hex}00000000{ts2:08x}{ln}{enc}"

def _session_loop(host, port, state, acc, target_uid, mode, tag):
    while True:
        s = None
        try:
            if not spam_running:
                time.sleep(0.5); continue

            s = socket.create_connection((host, int(port)), timeout=15)
            s.settimeout(20)
            auth_hex = BuildAuthToken(acc["uid"], acc["jwt"], acc["ts"], acc["key"], acc["iv"], mode=mode)
            s.sendall(bytes.fromhex(auth_hex))
            state["ready"] = True
            state["online" if tag == "ChaT" else "online2"] = True
            time.sleep(0.5)

            pkt = SPamSqForSpm(target_uid, acc["key"], acc["iv"])
            count = 0
            s.settimeout(1.0)
            while spam_running and count < 50:
                try:
                    s.sendall(pkt)
                    count += 1
                    state["sent"] = state.get("sent", 0) + 1
                except Exception:
                    break
                try:
                    resp = s.recv(9999)
                    if not resp or len(resp) < 20:
                        break
                except socket.timeout:
                    pass
                except Exception:
                    break
                time.sleep(0.5)
        except Exception:
            pass
        finally:
            state["online" if tag == "ChaT" else "online2"] = False
            state["ready"] = False
            if s:
                try: s.close()
                except Exception: pass
        time.sleep(1)

def start_all():
    global started
    if started: return
    started = True
    print(f"[START] Logging in {len(ACCOUNTS)} accounts...", flush=True)

    import concurrent.futures

    def _login_one(acc):
        try:
            result = asyncio.run(login_engine.do_login(acc["uid"], acc["password"], "ME"))
            if not result:
                print(f"[LOGIN FAIL] {acc['uid']}", flush=True)
                return
            acc_data = {
                "uid": int(result["bot_uid"]),
                "name": result.get("account_name", "Unknown"),
                "jwt": result["token"], "ts": int(result["timestamp"]),
                "key": result["key"], "iv": result["iv"],
                "ip": result["online_ip"], "port": str(result["online_port"]),
                "ip2": result["chat_ip"], "port2": str(result["chat_port"]),
            }
            with lock:
                logged_accounts[acc_data["uid"]] = acc_data
                states[acc_data["uid"]] = {
                    "name": acc_data["name"], "sent": 0,
                    "online": False, "online2": False, "ready": False,
                }
            print(f"[LOGIN OK] {acc_data['name']} | {acc_data['uid']}", flush=True)
        except Exception as e:
            print(f"[LOGIN ERR] {acc['uid']}: {e}", flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        ex.map(_login_one, ACCOUNTS)

    print(f"[DONE] Logged in {len(logged_accounts)}/{len(ACCOUNTS)} accounts", flush=True)

def spawn_spam_threads(target_uid):
    for uid, acc in logged_accounts.items():
        state = states[uid]
        t1 = threading.Thread(target=_session_loop,
            args=(acc["ip"], acc["port"], state, acc, target_uid, "online", "ChaT"), daemon=True)
        t2 = threading.Thread(target=_session_loop,
            args=(acc["ip2"], acc["port2"], state, acc, target_uid, "chat", "OnLinE"), daemon=True)
        t1.start(); t2.start()

@app.route("/", methods=["GET"])
def root():
    return jsonify({"status": "ok", "service": "xAyOuB SpaM API",
                    "accounts": len(logged_accounts), "total": len(ACCOUNTS)})


@app.route("/api/start", methods=["POST", "GET"])
def api_start():
    global spam_running, current_target
    uid = request.args.get("uid")
    if not uid and request.is_json:
        uid = request.json.get("uid")
    if not uid or not str(uid).isdigit():
        return jsonify({"success": False, "message": "uid مطلوب (أرقام فقط)"}), 400
    if not logged_accounts:
        return jsonify({"success": False, "message": "لا توجد حسابات مسجلة"}), 400
    spam_running = True
    current_target = str(uid)
    spawn_spam_threads(current_target)
    return jsonify({"success": True, "target": current_target, "accounts": len(logged_accounts)})

@app.route("/api/stop", methods=["POST", "GET"])
def api_stop():
    global spam_running, current_target
    spam_running = False
    current_target = None
    return jsonify({"success": True})

@app.route("/api/status", methods=["GET"])
def api_status():
    with lock:
        online = [
            {"uid": str(uid), "name": s["name"], "sent": s.get("sent", 0),
             "online": s.get("online"), "online2": s.get("online2")}
            for uid, s in states.items()
        ]
    return jsonify({
        "spam_running": spam_running,
        "target": current_target,
        "accounts": online,
        "logged_in": len(logged_accounts),
        "total_accounts": len(ACCOUNTS),
        "total_sent": sum(a["sent"] for a in online),
    })
@app.route("/start", methods=["POST", "GET"])
def start_alias():
    return api_start()

@app.route("/stop", methods=["POST", "GET"])
def stop_alias():
    return api_stop()

@app.route("/status", methods=["GET"])
def status_alias():
    return api_status()

def _delayed_start():
    time.sleep(2)
    start_all()

threading.Thread(target=_delayed_start, daemon=True).start()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port)