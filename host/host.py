"""Remote control host. Runs only while its window is open. Close it to cut all access."""
import asyncio, ctypes, fractions, hashlib, hmac, io, json, os, re, secrets, shutil, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes
from pathlib import Path

import av
import dxcam
import mss
import numpy
from aiohttp import web, WSMsgType
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("REMOTE_DATA") or Path.home() / ".notgta6")
PORT = int(os.environ.get("REMOTE_PORT", "8765"))
ORIGINS = {"https://douglaspearson2828-alt.github.io",
           f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"}
MAX_FAILS, LOCK_SECONDS = 5, 15 * 60
NO_WINDOW = 0x08000000

try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    pass
user32 = ctypes.WinDLL("user32", use_last_error=True)

# ---------- password ----------
def scrypt(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)

def new_password():
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4))

def save_password(password):
    DATA.mkdir(parents=True, exist_ok=True)
    salt = secrets.token_bytes(16)
    (DATA / "auth.json").write_text(json.dumps(
        {"salt": salt.hex(), "hash": scrypt(password, salt).hex()}))

def check_password(password):
    auth = json.loads((DATA / "auth.json").read_text())
    return hmac.compare_digest(scrypt(password, bytes.fromhex(auth["salt"])),
                               bytes.fromhex(auth["hash"]))

# ---------- keyboard and mouse ----------
class MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t)]

class KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t)]

class _U(ctypes.Union):
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]

class INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("u", _U)]

INPUT_ERROR = ""  # set when Windows refuses injected input, shown on the page once

def _send(inp):
    global INPUT_ERROR
    if user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT)) != 1:
        code = ctypes.get_last_error() or ctypes.GetLastError()
        INPUT_ERROR = ("Windows blocked input (error %d)." % code) + (
            " Run start.bat as administrator." if code in (0, 5) else "")

def mouse(flags, dx=0, dy=0, data=0):
    _send(INPUT(0, _U(mi=MOUSEINPUT(dx, dy, data & 0xFFFFFFFF, flags, 0, 0))))

# browser KeyboardEvent.code -> Windows virtual key
VK = {"Backspace": 8, "Tab": 9, "Enter": 13, "ShiftLeft": 160, "ShiftRight": 161,
      "ControlLeft": 162, "ControlRight": 163, "AltLeft": 164, "AltRight": 165, "Pause": 19,
      "CapsLock": 20, "Escape": 27, "Space": 32, "PageUp": 33, "PageDown": 34, "End": 35,
      "Home": 36, "ArrowLeft": 37, "ArrowUp": 38, "ArrowRight": 39, "ArrowDown": 40,
      "PrintScreen": 44, "Insert": 45, "Delete": 46, "MetaLeft": 91, "MetaRight": 92,
      "ContextMenu": 93, "NumpadMultiply": 106, "NumpadAdd": 107, "NumpadSubtract": 109,
      "NumpadDecimal": 110, "NumpadDivide": 111, "NumpadEnter": 13, "NumLock": 144,
      "ScrollLock": 145, "Semicolon": 186, "Equal": 187, "Comma": 188, "Minus": 189,
      "Period": 190, "Slash": 191, "Backquote": 192, "BracketLeft": 219, "Backslash": 220,
      "BracketRight": 221, "Quote": 222}
VK.update({f"Key{c}": ord(c) for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"})
VK.update({f"Digit{i}": 48 + i for i in range(10)})
VK.update({f"Numpad{i}": 96 + i for i in range(10)})
VK.update({f"F{i}": 111 + i for i in range(1, 13)})
EXTENDED = {"ControlRight", "AltRight", "ArrowLeft", "ArrowUp", "ArrowRight", "ArrowDown",
            "Insert", "Delete", "Home", "End", "PageUp", "PageDown", "NumpadDivide",
            "NumpadEnter", "MetaLeft", "MetaRight", "ContextMenu", "PrintScreen", "NumLock"}
BUTTONS = {0: (0x0002, 0x0004), 1: (0x0020, 0x0040), 2: (0x0008, 0x0010)}

def key(code, down):
    vk = VK.get(code)
    if vk is None:
        return
    flags = (0 if down else 2) | (1 if code in EXTENDED else 0)
    _send(INPUT(1, _U(ki=KEYBDINPUT(vk, user32.MapVirtualKeyW(vk, 0), flags, 0, 0))))

# ---------- controller (virtual Xbox 360 pad) ----------
class Pad:
    # browser "standard" button index -> XInput bit (6 and 7 are the analog triggers)
    BITS = {0: 0x1000, 1: 0x2000, 2: 0x4000, 3: 0x8000, 4: 0x0100, 5: 0x0200, 8: 0x0020,
            9: 0x0010, 10: 0x0040, 11: 0x0080, 12: 0x0001, 13: 0x0002, 14: 0x0004,
            15: 0x0008, 16: 0x0400}

    def __init__(self):
        self.pad, self.error = None, ""

    def update(self, buttons, axes):
        if self.pad is None:
            if self.error:
                return
            try:
                import vgamepad
                self.pad = vgamepad.VX360Gamepad()
            except Exception as e:
                self.error = str(e)
                return
        clamp = lambda v: max(-1.0, min(1.0, float(v)))
        b = [max(0.0, clamp(v)) for v in buttons[:17]] + [0.0] * 17
        a = [clamp(v) for v in axes[:4]] + [0.0] * 4
        r = self.pad.report
        r.wButtons = sum(bit for i, bit in self.BITS.items() if b[i] > 0.5)
        r.bLeftTrigger, r.bRightTrigger = int(b[6] * 255), int(b[7] * 255)
        r.sThumbLX, r.sThumbLY = int(a[0] * 32767), int(-a[1] * 32767)
        r.sThumbRX, r.sThumbRY = int(a[2] * 32767), int(-a[3] * 32767)
        self.pad.update()

    def release(self):
        if self.pad:
            self.pad.reset()
            self.pad.update()
            self.pad = None

class Inputs:
    """Applies messages from the page and remembers what is held, so nothing sticks."""
    def __init__(self):
        self.keys, self.buttons, self.pad = set(), set(), Pad()

    def apply(self, m):
        t = m.get("t")
        if t == "key":
            down = bool(m["down"])
            key(m["code"], down)
            (self.keys.add if down else self.keys.discard)(m["code"])
        elif t == "move":  # absolute, 0..1 of the main screen
            x, y = (max(0.0, min(1.0, float(m[k]))) for k in ("x", "y"))
            mouse(0x8001, int(x * 65535), int(y * 65535))
        elif t == "rel":  # relative, for mouse-look in games
            mouse(0x0001, max(-2000, min(2000, int(m["dx"]))), max(-2000, min(2000, int(m["dy"]))))
        elif t == "button" and m["b"] in BUTTONS:
            down = bool(m["down"])
            mouse(BUTTONS[m["b"]][0 if down else 1])
            (self.buttons.add if down else self.buttons.discard)(m["b"])
        elif t == "wheel":
            mouse(0x0800, data=max(-600, min(600, int(m["d"]))))
        elif t == "pad":
            self.pad.update(m["buttons"], m["axes"])

    def release(self):
        for code in list(self.keys):
            key(code, False)
        for b in list(self.buttons):
            mouse(BUTTONS[b][1])
        self.keys.clear()
        self.buttons.clear()
        self.pad.release()

# ---------- server ----------
class State:
    fails, locked_until, client, status = 0, 0.0, None, "Starting..."

# name: (max width, frames per second, video bits per second, picture-mode JPEG quality)
QUALITY = {"low": (854, 30, 1_200_000, 35), "medium": (1280, 45, 3_000_000, 45),
           "high": (1600, 60, 6_000_000, 65),
           "720p30": (1280, 30, 5_000_000, 60), "1080p30": (1920, 30, 10_000_000, 70)}

class Screen:
    """Main screen as a BGRA array. Uses fast GPU capture, falls back to mss."""
    def __init__(self):
        self.cam, self.sct, self.last = None, None, None
        try:
            self.cam = dxcam.create(output_color="BGRA")
        except Exception:
            pass

    def grab(self):
        if self.cam is not None:
            try:
                frame = self.cam.grab()  # None when nothing changed
                if frame is not None:
                    self.last = frame
                if self.last is not None:
                    return self.last
            except Exception:
                self.cam = None
        if self.sct is None:
            self.sct = mss.mss()
        return numpy.asarray(self.sct.grab(self.sct.monitors[1]))

class Encoder:
    """H.264 on the graphics card if possible. Output starts with 1 (keyframe) or 2."""
    def __init__(self, width, height, fps, bitrate):
        for name, options in (
                ("h264_nvenc", {"preset": "p1", "tune": "ull", "zerolatency": "1", "delay": "0",
                                "rc": "cbr", "profile": "baseline", "forced-idr": "1"}),
                ("libx264", {"preset": "ultrafast", "tune": "zerolatency", "profile": "baseline"})):
            try:
                c = av.CodecContext.create(name, "w")
                c.width, c.height, c.pix_fmt = width, height, "yuv420p"
                c.time_base, c.framerate = fractions.Fraction(1, fps), fps
                c.bit_rate, c.gop_size, c.max_b_frames = bitrate, fps * 4, 0
                c.options = options
                c.open()
                break
            except Exception:
                if name == "libx264":
                    raise
        self.codec, self.count = c, 0

    def encode(self, frame):
        picture = av.VideoFrame.from_ndarray(frame, format="bgra").reformat(
            self.codec.width, self.codec.height, "yuv420p", interpolation="FAST_BILINEAR")
        picture.pts = self.count
        self.count += 1
        return [(b"\x01" if p.is_keyframe else b"\x02") + bytes(p) for p in self.codec.encode(picture)]

def picture(frame, width, height, quality):
    img = Image.frombuffer("RGB", (frame.shape[1], frame.shape[0]), frame.tobytes(), "raw", "BGRX", 0, 1)
    out = io.BytesIO()
    img.resize((width, height), Image.BILINEAR).save(out, "JPEG", quality=quality)
    return b"\x00" + out.getvalue()

async def stream(ws, view):
    """Send more only after the page confirms earlier frames, so slow links never pile up lag."""
    loop, pool = asyncio.get_running_loop(), ThreadPoolExecutor(1)
    screen = await loop.run_in_executor(pool, Screen)
    encoder, setting, last, last_sent = None, None, None, 0.0

    def produce():
        nonlocal encoder, setting, last, last_sent
        width, fps, bitrate, jpeg = QUALITY[view["quality"]]
        frame = screen.grab()
        full_h, full_w = frame.shape[:2]
        width = min(width, full_w) // 2 * 2
        height = round(full_h * width / full_w) // 2 * 2
        wanted = (view["quality"], view["video"], width, height)
        if wanted != setting:
            setting, last = wanted, None
            encoder = Encoder(width, height, fps, bitrate) if view["video"] else None
        # skip a screen that has not changed, but refresh now and then
        if frame is last and time.monotonic() - last_sent < 0.5:
            return []
        last, last_sent = frame, time.monotonic()
        return encoder.encode(frame) if encoder else [picture(frame, width, height, jpeg)]

    try:
        while not ws.closed:
            start = loop.time()
            fps = QUALITY[view["quality"]][1]
            if view["video"] is not None and view["pending"] < (6 if view["video"] else 2):
                for data in await loop.run_in_executor(pool, produce):
                    view["pending"] += 1
                    await ws.send_bytes(data)
            await asyncio.sleep(max(0.001, 1 / fps - (loop.time() - start)))
    finally:
        pool.shutdown(wait=False)

async def socket(request):
    if request.headers.get("Origin") not in ORIGINS:
        return web.Response(status=403)
    ws = web.WebSocketResponse(heartbeat=20, max_msg_size=4096)
    await ws.prepare(request)

    async def refuse(reason):
        await ws.send_json({"t": "error", "message": reason})
        await ws.close()
        return ws

    try:
        first = await ws.receive_json(timeout=15)
        password = str(first["password"])[:128]
    except Exception:
        await ws.close()
        return ws
    if time.time() < State.locked_until:
        return await refuse("Locked after too many wrong passwords. Try again later.")
    # counted before checking so parallel guesses cannot slip past the limit
    State.fails += 1
    if State.fails >= MAX_FAILS:
        State.locked_until = time.time() + LOCK_SECONDS
    if not await asyncio.to_thread(check_password, password):
        await asyncio.sleep(1.5)
        if State.fails >= MAX_FAILS:
            State.fails = 0
        return await refuse("Wrong password.")
    State.fails, State.locked_until = 0, 0.0
    if State.client is not None and not State.client.closed:
        await State.client.close()  # newest login wins

    State.client = ws
    inputs, view = Inputs(), {"quality": "medium", "video": None, "pending": 0}
    await ws.send_json({"t": "ok"})
    sender = asyncio.create_task(stream(ws, view))
    try:
        async for msg in ws:
            if msg.type != WSMsgType.TEXT:
                continue
            try:
                m = json.loads(msg.data)
                if m.get("t") == "ack":
                    view["pending"] = max(0, view["pending"] - 1)
                elif m.get("t") == "quality" and m.get("q") in QUALITY:
                    view["quality"], view["video"] = m["q"], bool(m.get("video"))
                elif State.client is ws:
                    inputs.apply(m)
                    if INPUT_ERROR and not view.get("input_warned"):
                        view["input_warned"] = True
                        await ws.send_json({"t": "error", "message": INPUT_ERROR})
                    if m.get("t") == "pad" and inputs.pad.error and not view.get("pad_warned"):
                        view["pad_warned"] = True
                        await ws.send_json({"t": "error", "message": "Controller unavailable: " + inputs.pad.error})
            except (ValueError, KeyError, TypeError):
                pass
    finally:
        sender.cancel()
        inputs.release()
        if State.client is ws:
            State.client = None
    return ws

async def index(_):
    return web.FileResponse(ROOT / "index.html")

def make_app():
    app = web.Application()
    app.add_routes([web.get("/", index), web.get("/ws", socket)])
    return app

# ---------- tunnel and address ----------
def find_cloudflared():
    local = DATA / "cloudflared.exe"
    return str(local) if local.exists() else shutil.which("cloudflared")

def publish(url):
    """Put the current tunnel address on the repo's 'address' branch, without touching your files."""
    def git(*args, data=None):
        return subprocess.run(["git", "-C", str(ROOT), *args], input=data, capture_output=True,
                              check=True, timeout=60, creationflags=NO_WINDOW,
                              env={**os.environ, "GCM_INTERACTIVE": "never",
                                   "GIT_TERMINAL_PROMPT": "0"}).stdout.decode().strip()
    blob = git("hash-object", "-w", "--stdin", data=json.dumps({"url": url}).encode())
    tree = git("mktree", data=f"100644 blob {blob}\taddress.json\n".encode())
    commit = git("commit-tree", tree, "-m", "address")
    git("push", "-f", "origin", f"{commit}:refs/heads/address")

class Server:
    def __init__(self, tunnel=True):
        self.tunnel, self.proc = tunnel, None
        self.loop = asyncio.new_event_loop()

    def run(self):
        asyncio.set_event_loop(self.loop)
        runner = web.AppRunner(make_app())
        try:
            self.loop.run_until_complete(runner.setup())
            self.loop.run_until_complete(web.TCPSite(runner, "127.0.0.1", PORT).start())
        except OSError:
            State.status = "Port busy. Is it already running?"
            return
        State.status = "Ready (this PC only)"
        if self.tunnel:
            threading.Thread(target=self.open_tunnel, daemon=True).start()
        self.loop.run_forever()

    def open_tunnel(self):
        exe = find_cloudflared()
        if not exe:
            State.status = "cloudflared missing. Run setup.ps1."
            return
        State.status = "Opening tunnel..."
        self.proc = subprocess.Popen(
            [exe, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{PORT}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, errors="replace",
            creationflags=NO_WINDOW)
        found = False
        for line in self.proc.stderr:
            m = re.search(r"https://[a-z0-9-]+\.trycloudflare\.com", line)
            if m and not found and "api.trycloudflare" not in m.group():
                found = True
                try:
                    publish(m.group())
                    State.status = "Online. Open your GitHub page."
                except Exception:
                    State.status = "Tunnel up, but publishing the address failed."
        State.status = "Tunnel closed. Restart this program."

    def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                publish("")
            except Exception:
                pass

# ---------- window ----------
def main():
    import tkinter as tk
    from tkinter import messagebox
    root = tk.Tk()
    root.title("Remote control host")
    root.attributes("-topmost", True)
    root.resizable(False, False)

    if "--new-password" in sys.argv or not (DATA / "auth.json").exists():
        password = new_password()
        save_password(password)
        root.withdraw()
        box = tk.Toplevel(root)
        box.title("Your password (shown once)")
        tk.Label(box, text="Memorise this. It is not stored anywhere readable.", padx=20, pady=10).pack()
        field = tk.Entry(box, font=("Consolas", 20), width=22, justify="center")
        field.insert(0, password)
        field.config(state="readonly")
        field.pack(padx=20)
        def copy_and_close():
            root.clipboard_clear()
            root.clipboard_append(password)
            root.update()
            box.destroy()
        tk.Button(box, text="Copy and continue", command=copy_and_close).pack(pady=12)
        root.wait_window(box)
        root.deiconify()

    status = tk.Label(root, width=42, pady=8)
    status.pack()
    who = tk.Label(root, font=("Segoe UI", 12, "bold"), pady=6)
    who.pack()
    server = Server(tunnel="--local" not in sys.argv)
    threading.Thread(target=server.run, daemon=True).start()

    def quit_all():
        server.stop()
        root.destroy()
    tk.Button(root, text="STOP and disconnect", command=quit_all).pack(pady=10)
    root.protocol("WM_DELETE_WINDOW", quit_all)

    def refresh():
        live = State.client is not None
        status.config(text=State.status)
        who.config(text="SOMEONE IS CONNECTED" if live else "Nobody connected",
                   fg="red" if live else "gray")
        root.after(500, refresh)
    refresh()
    root.mainloop()

if __name__ == "__main__":
    main()
